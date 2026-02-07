import express from 'express';
import helmet from 'helmet';
import cookieParser from 'cookie-parser';
import crypto from 'crypto';
import httpProxy from 'http-proxy';

const PORT = Number(process.env.PORT || 18800);
const UPSTREAM = process.env.UPSTREAM || 'http://127.0.0.1:18789';

const USERNAME = process.env.LOGIN_USER || 'aadi';
const PASSWORD = process.env.LOGIN_PASS || 'Aadi@6350';
const COOKIE_NAME = process.env.COOKIE_NAME || 'oc_session';
const SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const SESSION_TTL_MS = Number(process.env.SESSION_TTL_MS || String(7 * 24 * 3600 * 1000));

const app = express();
app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.urlencoded({ extended: false }));
app.use(cookieParser());

// In-memory sessions (fine for single VPS)
const sessions = new Map();
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of sessions.entries()) {
    if (v.expiresAt <= now) sessions.delete(k);
  }
}, 60_000).unref();

function sign(data) {
  return crypto.createHmac('sha256', SECRET).update(data).digest('hex');
}

function newSession() {
  const id = crypto.randomBytes(24).toString('base64url');
  const payload = `${id}.${Date.now()}`;
  const token = `${payload}.${sign(payload)}`;
  sessions.set(token, { expiresAt: Date.now() + SESSION_TTL_MS });
  return token;
}

function isValidSession(token) {
  if (!token) return false;
  const v = sessions.get(token);
  if (!v) return false;
  if (v.expiresAt <= Date.now()) {
    sessions.delete(token);
    return false;
  }
  return true;
}

function requireAuth(req, res, next) {
  if (req.path === '/login' || req.path === '/logout' || req.path.startsWith('/login-assets/')) return next();
  const token = req.cookies?.[COOKIE_NAME];
  if (isValidSession(token)) return next();
  const nextUrl = encodeURIComponent(req.originalUrl || '/');
  return res.redirect(`/login?next=${nextUrl}`);
}

app.use('/login-assets', express.static(new URL('./ui', import.meta.url).pathname, { maxAge: '1h' }));

app.get('/login', (req, res) => {
  res.type('html').send(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover" />
  <meta name="theme-color" content="#070712" />
  <title>OpenClaw Login</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
  <script src="https://cdn.tailwindcss.com"></script>
  <style>
    :root{ color-scheme: dark; }
    body{ font-family: Inter, system-ui; background:
      radial-gradient(1100px 600px at 18% 10%, rgba(167,139,250,.22), transparent 55%),
      radial-gradient(900px 600px at 70% 30%, rgba(34,211,238,.14), transparent 60%),
      radial-gradient(800px 600px at 50% 90%, rgba(52,211,153,.10), transparent 60%),
      #070712;
    }
    .card{ background: rgba(12,12,24,.72); backdrop-filter: blur(12px); }
    .border-soft{ border: 1px solid rgba(255,255,255,.10); }
    .muted{ color: rgba(255,255,255,.72); }
  </style>
</head>
<body class="text-white min-h-screen flex items-center justify-center px-4">
  <div class="w-full max-w-md">
    <div class="card border-soft rounded-3xl shadow-2xl p-6 sm:p-7">
      <div class="flex items-center gap-3">
        <div class="w-10 h-10 rounded-2xl bg-white/10 border-soft flex items-center justify-center">
          <span class="text-lg font-bold">OC</span>
        </div>
        <div>
          <div class="text-xl font-semibold">OpenClaw Control</div>
          <div class="text-sm muted">Sign in to continue</div>
        </div>
      </div>

      <form class="mt-6" method="post" action="/login">
        <input type="hidden" name="next" value="${(req.query.next ?? '/').toString().replace(/"/g,'&quot;')}" />

        <label class="block text-sm muted">Username</label>
        <input name="username" autocomplete="username" required
          class="mt-2 w-full px-4 py-3 rounded-2xl bg-white/5 border-soft outline-none focus:ring-2 focus:ring-cyan-400/40" />

        <label class="block text-sm muted mt-4">Password</label>
        <input type="password" name="password" autocomplete="current-password" required
          class="mt-2 w-full px-4 py-3 rounded-2xl bg-white/5 border-soft outline-none focus:ring-2 focus:ring-violet-400/40" />

        ${(req.query.err ? `<div class="mt-4 text-sm text-rose-300">Invalid username or password</div>` : '')}

        <button class="mt-5 w-full py-3 rounded-2xl font-semibold bg-gradient-to-r from-cyan-400/90 via-violet-400/90 to-emerald-400/90 text-black hover:opacity-95 active:scale-[0.99] transition">
          Sign in
        </button>

        <div class="mt-4 text-xs muted">
          Tip: your browser can remember this login.
        </div>
      </form>
    </div>

    <div class="mt-4 text-center text-xs muted">
      Protected access • Powered by Aadi
    </div>
  </div>
</body>
</html>`);
});

app.post('/login', (req, res) => {
  const { username, password, next } = req.body || {};
  if (username === USERNAME && password === PASSWORD) {
    const token = newSession();
    res.cookie(COOKIE_NAME, token, {
      httpOnly: true,
      sameSite: 'lax',
      secure: true, // we will serve behind HTTPS
      maxAge: SESSION_TTL_MS,
      path: '/',
    });
    return res.redirect(next || '/');
  }
  const nextUrl = encodeURIComponent(next || '/');
  return res.redirect(`/login?err=1&next=${nextUrl}`);
});

app.get('/logout', (req, res) => {
  const token = req.cookies?.[COOKIE_NAME];
  if (token) sessions.delete(token);
  res.clearCookie(COOKIE_NAME, { path: '/' });
  res.redirect('/login');
});

// Proxy
const proxy = httpProxy.createProxyServer({
  target: UPSTREAM,
  changeOrigin: true,
  ws: true,
  secure: false,
});

proxy.on('error', (err, req, res) => {
  try {
    if (res && !res.headersSent) {
      res.writeHead(502, { 'content-type': 'text/plain' });
    }
    res?.end(`Bad Gateway: ${err?.message || err}`);
  } catch {}
});

app.use(requireAuth);

app.use((req, res) => {
  proxy.web(req, res, { target: UPSTREAM });
});

const server = app.listen(PORT, '127.0.0.1', () => {
  console.log(`OpenClaw auth proxy listening on http://127.0.0.1:${PORT} -> ${UPSTREAM}`);
});

server.on('upgrade', (req, socket, head) => {
  // NOTE: we can't read cookies from WS easily here reliably; OpenClaw UI loads over HTTP first.
  // Browser will reuse session cookie, and WS upgrade request includes Cookie header.
  const cookies = req.headers.cookie || '';
  const m = cookies.match(new RegExp(`${COOKIE_NAME}=([^;]+)`));
  const token = m ? decodeURIComponent(m[1]) : null;
  if (!isValidSession(token)) {
    socket.destroy();
    return;
  }
  proxy.ws(req, socket, head, { target: UPSTREAM });
});
