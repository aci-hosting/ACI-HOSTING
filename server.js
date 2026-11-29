// ACI Hosting - servidor do painel
const express = require('express'), fs = require('fs'), path = require('path');
const crypto = require('crypto'), { spawn } = require('child_process');
const multer = require('multer'), AdmZip = require('adm-zip');

const PORT = process.env.PORT || 3000;
const BOT_PORT = process.env.BOT_PORT || 3006;
const http = require('http');
const PASS = process.env.ADMIN_PASSWORD || 'mudar123';
const TOKEN = crypto.createHash('sha256').update('aci:' + PASS + ':' + (process.env.SECRET || '')).digest('hex');
const ROOT = path.resolve(process.env.BOT_DIR || path.join(__dirname, 'bot'));
fs.mkdirSync(ROOT, { recursive: true });

const CFG = path.join(__dirname, 'config.json');
let cfg = { cmd: 'npm start', env: {}, auto: false };
try { cfg = { ...cfg, ...JSON.parse(fs.readFileSync(CFG, 'utf8')) }; } catch {}
const saveCfg = () => fs.writeFileSync(CFG, JSON.stringify(cfg, null, 2));

// ---------- processo do bot ----------
let child = null, startedAt = 0, restarts = 0, logs = [];
const clients = new Set();
function log(m, k = 'out') {
  const l = { t: Date.now(), k, m: String(m).replace(/\r/g, '') };
  logs.push(l); if (logs.length > 800) logs.shift();
  for (const r of clients) r.write('data: ' + JSON.stringify(l) + '\n\n');
}
function run(cmd, done) {
  const p = spawn(cmd, { cwd: ROOT, shell: true });
  p.stdout.on('data', d => log(d)); p.stderr.on('data', d => log(d, 'err'));
  p.on('close', done); return p;
}
function start() {
  if (child) return;
  if (!fs.readdirSync(ROOT).length) return log('A pasta do bot esta vazia. Envia os ficheiros em Ficheiros.', 'sys');
  cfg.auto = true; saveCfg(); child = { pending: true };
  const go = () => {
    log('A iniciar: ' + cfg.cmd, 'sys');
    const p = spawn(cfg.cmd, { cwd: ROOT, shell: true, detached: true, env: { ...process.env, PORT: String(BOT_PORT), ...cfg.env } });
    child = p; startedAt = Date.now();
    p.stdout.on('data', d => log(d)); p.stderr.on('data', d => log(d, 'err'));
    p.on('close', code => {
      log('Processo terminou (codigo ' + code + ')', 'sys'); child = null;
      if (cfg.auto) { restarts++; log('Reinicio automatico em 5s', 'sys'); setTimeout(start, 5000); }
    });
  };
  if (fs.existsSync(path.join(ROOT, 'package.json')) && !fs.existsSync(path.join(ROOT, 'node_modules'))) {
    log('A instalar dependencias (npm install)...', 'sys');
    run('npm install --omit=dev --no-audit --no-fund', c => (c === 0 ? go() : (log('npm install falhou', 'err'), child = null)));
  } else go();
}
function stop() {
  cfg.auto = false; saveCfg();
  if (child && child.pid) { try { process.kill(-child.pid, 'SIGTERM'); } catch { try { child.kill(); } catch {} } }
  else child = null;
}

// ---------- app ----------
const app = express();
app.set('trust proxy', 1);
// ponte: /bot/... -> bot (127.0.0.1:BOT_PORT). Tem de vir antes do express.json
app.use('/bot', (req, res) => {
  const p = http.request({ host: '127.0.0.1', port: BOT_PORT, path: req.url, method: req.method,
    headers: { ...req.headers, host: '127.0.0.1:' + BOT_PORT } }, r => { res.writeHead(r.statusCode, r.headers); r.pipe(res); });
  p.on('error', () => res.status(502).json({ error: 'Bot desligado ou sem resposta' }));
  req.pipe(p);
});
app.use(express.json({ limit: '5mb' }));
const fails = new Map();
const cookie = req => Object.fromEntries((req.headers.cookie || '').split(';').map(s => s.trim().split('=')).filter(a => a[0]));
const authed = req => { const c = cookie(req).aci || ''; return c.length === TOKEN.length && crypto.timingSafeEqual(Buffer.from(c), Buffer.from(TOKEN)); };

app.post('/api/login', (req, res) => {
  const f = fails.get(req.ip) || { n: 0, t: 0 };
  if (f.n >= 8 && Date.now() - f.t < 600000) return res.status(429).json({ error: 'Muitas tentativas. Espera 10 minutos.' });
  if (req.body.password !== PASS) { fails.set(req.ip, { n: f.n + 1, t: Date.now() }); return res.status(401).json({ error: 'Palavra-passe errada' }); }
  fails.delete(req.ip);
  res.setHeader('Set-Cookie', `aci=${TOKEN}; HttpOnly; SameSite=Lax; Path=/; Max-Age=2592000${req.secure ? '; Secure' : ''}`);
  res.json({ ok: true });
});
app.post('/api/logout', (req, res) => { res.setHeader('Set-Cookie', 'aci=; Path=/; Max-Age=0'); res.json({ ok: true }); });
app.use('/api', (req, res, next) => (authed(req) ? next() : res.status(401).json({ error: 'Sem sessao' })));

app.get('/api/status', (req, res) => res.json({
  running: !!(child && child.pid), starting: !!(child && child.pending),
  uptime: child && child.pid ? Date.now() - startedAt : 0, restarts, auto: cfg.auto, cmd: cfg.cmd,
  ram: Math.round(process.memoryUsage().rss / 1048576)
}));
app.post('/api/start', (req, res) => { start(); res.json({ ok: true }); });
app.post('/api/stop', (req, res) => { stop(); res.json({ ok: true }); });
app.post('/api/restart', (req, res) => {
  stop(); const t = setInterval(() => { if (!child) { clearInterval(t); start(); } }, 300); res.json({ ok: true });
});

app.get('/api/logs', (req, res) => {
  res.set({ 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' });
  res.flushHeaders(); logs.slice(-300).forEach(l => res.write('data: ' + JSON.stringify(l) + '\n\n'));
  clients.add(res); const hb = setInterval(() => res.write(': ping\n\n'), 20000);
  req.on('close', () => { clients.delete(res); clearInterval(hb); });
});
app.post('/api/logs/clear', (req, res) => { logs = []; res.json({ ok: true }); });

const safe = p => { const f = path.resolve(ROOT, p || ''); if (f !== ROOT && !f.startsWith(ROOT + path.sep)) throw new Error('Caminho invalido'); return f; };
const wrap = fn => (req, res) => { try { fn(req, res); } catch (e) { res.status(400).json({ error: e.message }); } };

app.get('/api/files', wrap((req, res) => {
  const d = safe(req.query.p);
  const items = fs.readdirSync(d, { withFileTypes: true }).map(e => ({
    name: e.name, dir: e.isDirectory(), size: e.isDirectory() ? 0 : fs.statSync(path.join(d, e.name)).size
  })).sort((a, b) => b.dir - a.dir || a.name.localeCompare(b.name));
  res.json({ items });
}));
app.get('/api/file', wrap((req, res) => {
  const f = safe(req.query.p);
  if (fs.statSync(f).size > 1048576) throw new Error('Ficheiro grande demais para editar (max 1 MB)');
  res.json({ content: fs.readFileSync(f, 'utf8') });
}));
app.put('/api/file', wrap((req, res) => {
  const f = safe(req.body.p); fs.mkdirSync(path.dirname(f), { recursive: true });
  fs.writeFileSync(f, req.body.content || ''); res.json({ ok: true });
}));
app.post('/api/mkdir', wrap((req, res) => { fs.mkdirSync(safe(req.body.p), { recursive: true }); res.json({ ok: true }); }));
app.delete('/api/file', wrap((req, res) => {
  const f = safe(req.query.p); if (f === ROOT) throw new Error('Nao podes apagar a raiz');
  fs.rmSync(f, { recursive: true, force: true }); res.json({ ok: true });
}));
const up = multer({ storage: multer.memoryStorage(), limits: { fileSize: 60 * 1048576 } });
app.post('/api/upload', up.array('f'), wrap((req, res) => {
  const d = safe(req.query.dir); fs.mkdirSync(d, { recursive: true });
  for (const f of req.files) {
    if (req.query.unzip === '1' && /\.zip$/i.test(f.originalname)) new AdmZip(f.buffer).extractAllTo(d, true);
    else fs.writeFileSync(path.join(d, path.basename(f.originalname)), f.buffer);
  }
  res.json({ ok: true });
}));

app.get('/api/config', (req, res) => res.json({ cmd: cfg.cmd, env: cfg.env }));
app.post('/api/config', (req, res) => {
  cfg.cmd = String(req.body.cmd || 'npm start').trim(); cfg.env = req.body.env || {}; saveCfg(); res.json({ ok: true });
});

app.use(express.static(path.join(__dirname, 'public')));
app.listen(PORT, () => {
  console.log('ACI Hosting na porta ' + PORT);
  if (cfg.auto) start();
  // evita que o Render durma: o painel visita-se a si proprio
  if (process.env.RENDER_EXTERNAL_URL) setInterval(() => fetch(process.env.RENDER_EXTERNAL_URL).catch(() => {}), 600000);
});
