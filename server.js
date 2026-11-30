require('dotenv').config();
const express = require('express');
const session = require('express-session');
const rateLimit = require('express-rate-limit');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASS = process.env.ADMIN_PASS || 'change-me';
const SESSION_SECRET = process.env.SESSION_SECRET || 'change-me-too';
const DATA_DIR = path.join(__dirname, 'data');
const DATA_FILE = path.join(DATA_DIR, 'data.json');

// ---------- init data ----------
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
if (!fs.existsSync(DATA_FILE)) fs.writeFileSync(DATA_FILE, '[]');

// ---------- app setup ----------
app.set('trust proxy', true);
app.use(express.json({ limit: '100kb' }));
app.use(express.urlencoded({ extended: true, limit: '100kb' }));
app.use(session({
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 1000 * 60 * 60 * 8
  }
}));

// ---------- helpers ----------
function getClientIp(req) {
  // 1. Netlify
  let ip = req.headers['x-nf-client-connection-ip'];
  
  // 2. Cloudflare
  if (!ip) ip = req.headers['cf-connecting-ip'];
  
  // 3. Vercel
  if (!ip) ip = req.headers['x-real-ip'];
  
  // 4. Γενικό proxy (Nginx, Render, κλπ) - παίρνουμε την πρώτη IP
  if (!ip) {
    const xff = req.headers['x-forwarded-for'];
    if (xff) ip = xff.split(',')[0].trim();
  }
  
  // 5. Τοπική σύνδεση
  if (!ip) ip = req.socket.remoteAddress;
  
  // Καθαρίζουμε το IPv6 format (π.χ. ::ffff:192.168.1.1 -> 192.168.1.1)
  if (ip && ip.startsWith('::ffff:')) {
    ip = ip.substring(7);
  }
  
  return ip || 'unknown';
}

function loadData() {
  try { return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')); }
  catch { return []; }
}

function saveData(arr) {
  const tmp = DATA_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(arr, null, 2));
  fs.renameSync(tmp, DATA_FILE);
}

function appendEntry(entry) {
  const data = loadData();
  data.unshift(entry);
  if (data.length > 2000) data.length = 2000;
  saveData(data);
}

function escapeHtml(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));
}

// ---------- rate limiters ----------
const visitLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 60,
  standardHeaders: true,
  legacyHeaders: false,
  skip: req => req.path.startsWith('/admin') || req.path.startsWith('/api/admin')
});

const contactLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  max: 5,
  message: { ok: false, error: 'Πολλά αιτήματα. Δοκίμασε αργότερα.' }
});

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  message: 'Πολλές προσπάθειες. Δοκίμασε σε 15 λεπτά.'
});

// ---------- visit logging middleware ----------
app.use(visitLimiter);
app.use((req, res, next) => {
  if (
    req.path.startsWith('/admin') ||
    req.path.startsWith('/api/admin') ||
    req.path === '/favicon.ico'
  ) return next();

  const isBot = /bot|crawler|spider|preview|facebookexternalhit/i
    .test(req.headers['user-agent'] || '');
  if (isBot) return next();

  appendEntry({
    time: new Date().toISOString(),
    ip: getClientIp(req),
    type: 'visit',
    method: req.method,
    path: req.path,
    ua: req.headers['user-agent'] || '',
    referer: req.headers['referer'] || '',
    lang: req.headers['accept-language'] || ''
  });
  next();
});

// ---------- static site ----------
app.use(express.static(__dirname, { index: 'index.html', extensions: ['html'] }));

// ---------- contact API ----------
app.post('/api/contact', contactLimiter, (req, res) => {
  const { name, phone, msg } = req.body || {};
  if (!name || !phone || !msg) {
    return res.status(400).json({ ok: false, error: 'Συμπλήρωσε όλα τα πεδία.' });
  }
  if (String(name).length > 100 || String(phone).length > 40 || String(msg).length > 2000) {
    return res.status(400).json({ ok: false, error: 'Πολύ μεγάλο κείμενο.' });
  }
  appendEntry({
    time: new Date().toISOString(),
    ip: getClientIp(req),
    type: 'contact',
    name: String(name).slice(0, 100),
    phone: String(phone).slice(0, 40),
    msg: String(msg).slice(0, 2000),
    ua: req.headers['user-agent'] || ''
  });
  res.json({ ok: true });
});

// ---------- admin auth ----------
function requireAuth(req, res, next) {
  if (req.session && req.session.loggedIn) return next();
  return res.redirect('/admin/login');
}

app.get('/admin/login', (req, res) => {
  res.send(renderLogin(''));
});

app.post('/admin/login', loginLimiter, (req, res) => {
  const { user, pass } = req.body || {};
  if (user === ADMIN_USER && pass === ADMIN_PASS) {
    req.session.loggedIn = true;
    return res.redirect('/admin');
  }
  return res.status(401).send(renderLogin('Λάθος στοιχεία σύνδεσης.'));
});

app.get('/admin/logout', (req, res) => {
  req.session.destroy(() => res.redirect('/admin/login'));
});

// ---------- admin dashboard ----------
app.get('/admin', requireAuth, (req, res) => {
  const all = loadData();
  const visits = all.filter(d => d.type === 'visit');
  const contacts = all.filter(d => d.type === 'contact');
  const uniqueIps = new Set(all.map(v => v.ip)).size;
  const today = new Date().toISOString().slice(0, 10);
  const todayCount = visits.filter(v => v.time.startsWith(today)).length;

  const filter = req.query.filter;
  let rows = all;
  if (filter === 'contacts') rows = contacts;
  else if (filter === 'visits') rows = visits;

  const tableRows = rows.map(d => {
    if (d.type === 'contact') {
      return `<tr class="row-contact">
        <td class="mono">${new Date(d.time).toLocaleString('el-GR')}</td>
        <td class="mono">${escapeHtml(d.ip)}</td>
        <td><span class="badge">📩 Μήνυμα</span><br>
          <b>${escapeHtml(d.name)}</b> · ${escapeHtml(d.phone)}<br>
          <small>${escapeHtml(d.msg)}</small>
        </td>
      </tr>`;
    }
    return `<tr>
      <td class="mono">${new Date(d.time).toLocaleString('el-GR')}</td>
      <td class="mono">${escapeHtml(d.ip)}</td>
      <td><small>${escapeHtml(d.method)} ${escapeHtml(d.path)}</small><br>
        <small class="dim">${escapeHtml((d.ua || '').slice(0, 90))}</small>
      </td>
    </tr>`;
  }).join('');

  res.send(`<!DOCTYPE html><html lang="el"><head><meta charset="utf-8">
  <title>Admin · Επισκέψεις</title>
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <style>
    *{box-sizing:border-box}
    body{font-family:system-ui,sans-serif;background:#16130f;color:#f0e9dd;margin:0;padding:24px;line-height:1.5}
    .wrap{max-width:1200px;margin:0 auto}
    .top{display:flex;align-items:center;gap:16px;flex-wrap:wrap;margin-bottom:8px}
    h1{font-size:22px;margin:0}
    .top a{color:#e8a33d;text-decoration:none;font-size:13px}
    .top a:hover{text-decoration:underline}
    .stats{display:flex;gap:16px;margin:20px 0 24px;flex-wrap:wrap}
    .stat{background:#221d17;padding:16px 22px;border-radius:12px;border:1px solid rgba(242,235,222,.1);min-width:130px}
    .stat b{display:block;font-size:26px;color:#e8a33d}
    .stat span{font-size:12px;opacity:.7}
    .filters{display:flex;gap:8px;margin-bottom:16px;flex-wrap:wrap}
    .filters a{padding:6px 14px;border-radius:8px;border:1px solid rgba(242,235,222,.15);
      color:#f0e9dd;text-decoration:none;font-size:13px}
    .filters a.active{background:#e8a33d;color:#221605;border-color:#e8a33d;font-weight:600}
    table{width:100%;border-collapse:collapse;background:#1c1814;border-radius:12px;
      overflow:hidden;font-size:13px}
    th,td{padding:10px 14px;text-align:left;border-bottom:1px solid rgba(242,235,222,.07);vertical-align:top}
    th{background:#221d17;font-size:11px;text-transform:uppercase;letter-spacing:.06em;opacity:.7}
    tr.row-contact{background:rgba(232,163,61,.08)}
    .mono{font-family:'IBM Plex Mono',monospace;font-size:12px;white-space:nowrap}
    .dim{opacity:.55}
    .badge{display:inline-block;background:#e8a33d;color:#221605;font-size:10px;
      padding:2px 6px;border-radius:4px;font-weight:700;margin-bottom:4px}
    .empty{text-align:center;opacity:.5;padding:32px !important}
  </style></head><body><div class="wrap">
    <div class="top">
      <h1>📊 Dashboard</h1>
      <a href="/" target="_blank">↗ Άνοιγμα site</a>
      <a href="/admin/logout" style="margin-left:auto">Αποσύνδεση</a>
    </div>
    <div class="stats">
      <div class="stat"><b>${visits.length}</b><span>επισκέψεις</span></div>
      <div class="stat"><b>${uniqueIps}</b><span>μοναδικές IP</span></div>
      <div class="stat"><b>${todayCount}</b><span>σήμερα</span></div>
      <div class="stat"><b>${contacts.length}</b><span>μηνύματα</span></div>
    </div>
    <div class="filters">
      <a href="/admin" class="${!filter ? 'active' : ''}">Όλα</a>
      <a href="/admin?filter=visits" class="${filter === 'visits' ? 'active' : ''}">Επισκέψεις</a>
      <a href="/admin?filter=contacts" class="${filter === 'contacts' ? 'active' : ''}">Μηνύματα</a>
    </div>
    <table>
      <thead><tr><th>Ώρα</th><th>IP</th><th>Λεπτομέρειες</th></tr></thead>
      <tbody>${tableRows || '<tr><td colspan="3" class="empty">Καμία καταγραφή ακόμα</td></tr>'}</tbody>
    </table>
  </div></body></html>`);
});

function renderLogin(error) {
  return `<!DOCTYPE html><html lang="el"><head><meta charset="utf-8">
  <title>Admin Login</title>
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <style>
    body{font-family:system-ui,sans-serif;background:#16130f;color:#f0e9dd;
      display:grid;place-items:center;min-height:100vh;margin:0;padding:16px}
    form{background:#221d17;padding:32px;border-radius:14px;
      border:1px solid rgba(242,235,222,.1);width:100%;max-width:340px}
    h1{font-size:18px;margin:0 0 18px}
    label{display:block;font-size:13px;opacity:.8;margin-bottom:4px}
    input{width:100%;box-sizing:border-box;padding:10px;margin-bottom:14px;
      border-radius:8px;border:1px solid #333;background:#1a1611;color:#f0e9dd;font-size:14px}
    input:focus{outline:none;border-color:#e8a33d}
    button{width:100%;padding:11px;border-radius:8px;border:0;background:#e8a33d;
      color:#221605;font-weight:600;cursor:pointer;font-size:14px}
    button:hover{background:#c98a24}
    .err{background:#5a1a1a;color:#ffb3b3;padding:8px 12px;border-radius:8px;
      font-size:13px;margin-bottom:14px}
  </style></head><body>
  <form method="post" action="/admin/login">
    <h1>🔒 Admin</h1>
    ${error ? `<div class="err">${escapeHtml(error)}</div>` : ''}
    <label>Username</label>
    <input name="user" autocomplete="username" required autofocus>
    <label>Password</label>
    <input name="pass" type="password" autocomplete="current-password" required>
    <button>Σύνδεση</button>
  </form></body></html>`;
}

app.listen(PORT, () => {
  console.log(`\n✅ Server: http://localhost:${PORT}`);
  console.log(`🔒 Admin:  http://localhost:${PORT}/admin`);
  console.log(`👤 User:   ${ADMIN_USER}\n`);
});
