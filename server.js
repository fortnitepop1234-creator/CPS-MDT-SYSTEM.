// ═══════════════════════════════════════════════════════════════
//  CPS MDT — Secure Node.js / Express Backend
//  Passwords hashed with bcrypt. Sessions managed server-side.
//  Plain-text passwords NEVER leave this file.
// ═══════════════════════════════════════════════════════════════

const express  = require('express');
const session  = require('express-session');
const bcrypt   = require('bcryptjs');
const cors     = require('cors');
const path     = require('path');
const crypto   = require('crypto');

const app  = express();
const PORT = process.env.PORT || 3000;

// ── Middleware ──────────────────────────────────────────────────
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));
app.use(cors({ origin: true, credentials: true }));

// Session — secret is random each restart (fine for dev).
// For production set SESSION_SECRET in your environment variables.
app.use(session({
  secret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex'),
  resave: false,
  saveUninitialized: false,
  cookie: {
    secure: false,          // set true if you use HTTPS
    httpOnly: true,         // JS cannot read this cookie — prevents XSS theft
    maxAge: 8 * 60 * 60 * 1000  // 8 hours
  }
}));

// Serve the frontend from /public
app.use(express.static(path.join(__dirname, 'public')));

// ── In-memory database (replace with a real DB later if needed) ─
//
//  Passwords are hashed with bcrypt (cost factor 10).
//  To generate a new hash run:  node hash.js yourpassword
//
//  DEFAULT CREDENTIALS (change these before going live!):
//    admin   / Admin@CPS1
//    officer1/ Officer@1
//    trial1  / Trial@1
//    judge1  / Judge@1
//    lawyer1 / Lawyer@1

const USERS = {
  admin: {
    hash:     bcrypt.hashSync('Admin@CPS1', 10),
    role:     'admin',
    display:  'Admin',
    platform: 'VRChat',
    online:   false,
    shiftStart: null,
    lastSeen: null,
  },
  officer1: {
    hash:     bcrypt.hashSync('Officer@1', 10),
    role:     'officer',
    display:  'Officer_Hayes',
    platform: 'VRChat',
    online:   false,
    shiftStart: null,
    lastSeen: null,
  },
  trial1: {
    hash:     bcrypt.hashSync('Trial@1', 10),
    role:     'trial',
    display:  'Trial_Morgan',
    platform: 'VRChat',
    online:   false,
    shiftStart: null,
    lastSeen: null,
  },
  judge1: {
    hash:     bcrypt.hashSync('Judge@1', 10),
    role:     'judge',
    display:  'Judge_Vale',
    platform: 'VRChat',
    online:   false,
    shiftStart: null,
    lastSeen: null,
  },
  lawyer1: {
    hash:     bcrypt.hashSync('Lawyer@1', 10),
    role:     'lawyer',
    display:  'Atty_Rivers',
    platform: 'VRChat',
    online:   false,
    shiftStart: null,
    lastSeen: null,
  },
};

// All other MDT data lives here (cases, reports, etc.)
const DB = {
  cases:          [],
  reports:        [],
  warrants:       [],
  bolos:          [],
  evidence:       {},
  playerFiles:    [],
  dispatchMsgs:   [],
  shiftChannel:   [],
  shiftLog:       [],
  counters: {
    case: 1000, report: 100, warrant: 200, bolo: 50,
    playerFile: 300, dispatch: 0, shiftChannel: 0,
  }
};

// ── Auth helper ─────────────────────────────────────────────────
function requireAuth(req, res, next) {
  if (req.session && req.session.userKey) return next();
  res.status(401).json({ error: 'Not authenticated' });
}

function nowTime() {
  return new Date().toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit' });
}
function nowDate() {
  return new Date().toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
}
function formatDur(secs) {
  const h = Math.floor(secs / 3600), m = Math.floor((secs % 3600) / 60), s = secs % 60;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

// ══════════════════════════════════════════════════════════════
//  AUTH ROUTES
// ══════════════════════════════════════════════════════════════

// POST /api/login
app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password)
    return res.status(400).json({ error: 'Username and password required.' });

  const key = username.trim().toLowerCase();
  const user = USERS[key];

  if (!user) {
    // Timing-safe: compare against a dummy hash so response time doesn't leak user existence
    await bcrypt.compare(password, '$2a$10$invalidhashpaddinginvalidhashpaddinginvalidhashpad');
    return res.status(401).json({ error: 'Invalid credentials.' });
  }

  const match = await bcrypt.compare(password, user.hash);
  if (!match) return res.status(401).json({ error: 'Invalid credentials.' });

  // Set session — this stays on the server, never sent to browser
  req.session.userKey = key;
  req.session.save();

  user.online    = true;
  user.shiftStart = null;
  user.lastSeen  = Date.now();

  // Log login event to shift channel
  DB.counters.shiftChannel++;
  DB.shiftChannel.push({
    id: DB.counters.shiftChannel, type: 'login',
    display: user.display, role: user.role, key,
    time: nowTime(), date: nowDate()
  });

  // Return safe profile — NO password, NO hash
  res.json({
    key,
    role:     user.role,
    display:  user.display,
    platform: user.platform,
  });
});

// POST /api/logout
app.post('/api/logout', requireAuth, (req, res) => {
  const key  = req.session.userKey;
  const user = USERS[key];
  if (user) {
    if (user.shiftStart) {
      const dur = Math.floor((Date.now() - user.shiftStart) / 1000);
      DB.shiftLog.push({
        key, display: user.display, role: user.role,
        clockIn:     new Date(user.shiftStart).toLocaleTimeString('en-US', { hour12: false }),
        clockOut:    new Date().toLocaleTimeString('en-US', { hour12: false }),
        clockInDate: new Date(user.shiftStart).toLocaleDateString(),
        duration:    formatDur(dur)
      });
      DB.counters.shiftChannel++;
      DB.shiftChannel.push({
        id: DB.counters.shiftChannel, type: 'out',
        display: user.display, role: user.role, key,
        time: nowTime(), date: nowDate(), duration: formatDur(dur)
      });
    }
    DB.counters.shiftChannel++;
    DB.shiftChannel.push({
      id: DB.counters.shiftChannel, type: 'logout',
      display: user.display, role: user.role, key,
      time: nowTime(), date: nowDate()
    });
    user.online    = false;
    user.shiftStart = null;
    user.lastSeen  = Date.now();
  }
  req.session.destroy();
  res.json({ ok: true });
});

// GET /api/me — check current session
app.get('/api/me', requireAuth, (req, res) => {
  const key  = req.session.userKey;
  const user = USERS[key];
  if (!user) return res.status(401).json({ error: 'Session invalid.' });
  res.json({ key, role: user.role, display: user.display, platform: user.platform,
             shiftStart: user.shiftStart });
});

// ══════════════════════════════════════════════════════════════
//  SHIFT ROUTES
// ══════════════════════════════════════════════════════════════

// POST /api/shift/clockin
app.post('/api/shift/clockin', requireAuth, (req, res) => {
  const key  = req.session.userKey;
  const user = USERS[key];
  if (user.shiftStart) return res.status(400).json({ error: 'Already clocked in.' });
  user.shiftStart = Date.now();

  DB.counters.dispatch++;
  DB.dispatchMsgs.push({
    id: DB.counters.dispatch, type: 'dispatch',
    sender: user.display, senderKey: key,
    text: `${user.display} [${user.role.toUpperCase()}] has clocked IN and is now on patrol.`,
    time: nowTime()
  });
  DB.counters.shiftChannel++;
  DB.shiftChannel.push({
    id: DB.counters.shiftChannel, type: 'in',
    display: user.display, role: user.role, key,
    time: nowTime(), date: nowDate()
  });

  res.json({ shiftStart: user.shiftStart });
});

// POST /api/shift/clockout
app.post('/api/shift/clockout', requireAuth, (req, res) => {
  const key  = req.session.userKey;
  const user = USERS[key];
  if (!user.shiftStart) return res.status(400).json({ error: 'Not clocked in.' });

  const dur = Math.floor((Date.now() - user.shiftStart) / 1000);
  DB.shiftLog.push({
    key, display: user.display, role: user.role,
    clockIn:     new Date(user.shiftStart).toLocaleTimeString('en-US', { hour12: false }),
    clockOut:    new Date().toLocaleTimeString('en-US', { hour12: false }),
    clockInDate: new Date(user.shiftStart).toLocaleDateString(),
    duration:    formatDur(dur)
  });
  DB.counters.dispatch++;
  DB.dispatchMsgs.push({
    id: DB.counters.dispatch, type: 'info',
    sender: user.display, senderKey: key,
    text: `${user.display} has clocked OUT. Shift duration: ${formatDur(dur)}.`,
    time: nowTime()
  });
  DB.counters.shiftChannel++;
  DB.shiftChannel.push({
    id: DB.counters.shiftChannel, type: 'out',
    display: user.display, role: user.role, key,
    time: nowTime(), date: nowDate(), duration: formatDur(dur)
  });

  user.shiftStart = null;
  res.json({ duration: formatDur(dur) });
});

// GET /api/shift/roster — all users (no passwords/hashes)
app.get('/api/shift/roster', requireAuth, (req, res) => {
  const roster = Object.entries(USERS).map(([k, v]) => ({
    key:        k,
    display:    v.display,
    role:       v.role,
    platform:   v.platform,
    online:     v.online,
    shiftStart: v.shiftStart,
    lastSeen:   v.lastSeen,
  }));
  res.json(roster);
});

// GET /api/shift/channel
app.get('/api/shift/channel', requireAuth, (req, res) => {
  res.json(DB.shiftChannel);
});

// GET /api/shift/log
app.get('/api/shift/log', requireAuth, (req, res) => {
  res.json(DB.shiftLog);
});

// ══════════════════════════════════════════════════════════════
//  DISPATCH ROUTES
// ══════════════════════════════════════════════════════════════

app.get('/api/dispatch', requireAuth, (req, res) => {
  res.json(DB.dispatchMsgs);
});

app.post('/api/dispatch', requireAuth, (req, res) => {
  const { text, type } = req.body;
  if (!text || !text.trim()) return res.status(400).json({ error: 'Message required.' });
  const key  = req.session.userKey;
  const user = USERS[key];
  DB.counters.dispatch++;
  const msg = {
    id: DB.counters.dispatch, type: type || 'officer',
    sender: user.display, senderKey: key,
    text: text.trim(), time: nowTime()
  };
  DB.dispatchMsgs.push(msg);
  res.json(msg);
});

// ══════════════════════════════════════════════════════════════
//  CASE ROUTES
// ══════════════════════════════════════════════════════════════

app.get('/api/cases', requireAuth, (req, res) => {
  const key  = req.session.userKey;
  const user = USERS[key];
  // Officers only see their own cases; admin/judge/lawyer see all
  if (['admin','judge','lawyer'].includes(user.role)) return res.json(DB.cases);
  res.json(DB.cases.filter(c => c.officer === key));
});

app.post('/api/cases', requireAuth, (req, res) => {
  const key  = req.session.userKey;
  DB.counters.case++;
  const c = { id: `C-${DB.counters.case}`, officer: key,
    date: new Date().toLocaleDateString(), ...req.body };
  DB.cases.push(c);
  res.json(c);
});

app.put('/api/cases/:id', requireAuth, (req, res) => {
  const idx = DB.cases.findIndex(c => c.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'Not found.' });
  DB.cases[idx] = { ...DB.cases[idx], ...req.body };
  res.json(DB.cases[idx]);
});

// ══════════════════════════════════════════════════════════════
//  REPORT ROUTES
// ══════════════════════════════════════════════════════════════

app.get('/api/reports', requireAuth, (req, res) => {
  const key  = req.session.userKey;
  const user = USERS[key];
  if (['admin','judge','lawyer'].includes(user.role)) return res.json(DB.reports);
  res.json(DB.reports.filter(r => r.officer === key));
});

app.post('/api/reports', requireAuth, (req, res) => {
  const key = req.session.userKey;
  DB.counters.report++;
  const r = { id: `R-${DB.counters.report}`, officer: key,
    date: new Date().toLocaleDateString(), ...req.body };
  DB.reports.push(r);
  res.json(r);
});

// ══════════════════════════════════════════════════════════════
//  WARRANT ROUTES
// ══════════════════════════════════════════════════════════════

app.get('/api/warrants', requireAuth, (req, res) => res.json(DB.warrants));

app.post('/api/warrants', requireAuth, (req, res) => {
  const key = req.session.userKey;
  DB.counters.warrant++;
  const w = { id: `W-${DB.counters.warrant}`, requestedBy: key,
    status: 'Pending Review', date: new Date().toLocaleDateString(), ...req.body };
  DB.warrants.push(w);
  res.json(w);
});

app.put('/api/warrants/:id', requireAuth, (req, res) => {
  const idx = DB.warrants.findIndex(w => w.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'Not found.' });
  DB.warrants[idx] = { ...DB.warrants[idx], ...req.body };
  res.json(DB.warrants[idx]);
});

// ══════════════════════════════════════════════════════════════
//  BOLO ROUTES
// ══════════════════════════════════════════════════════════════

app.get('/api/bolos', requireAuth, (req, res) => res.json(DB.bolos));

app.post('/api/bolos', requireAuth, (req, res) => {
  const key = req.session.userKey;
  DB.counters.bolo++;
  const b = { id: `B-${DB.counters.bolo}`, createdBy: key,
    active: true, date: new Date().toLocaleDateString(), ...req.body };
  DB.bolos.push(b);
  res.json(b);
});

app.put('/api/bolos/:id', requireAuth, (req, res) => {
  const idx = DB.bolos.findIndex(b => b.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'Not found.' });
  DB.bolos[idx] = { ...DB.bolos[idx], ...req.body };
  res.json(DB.bolos[idx]);
});

// ══════════════════════════════════════════════════════════════
//  PLAYER FILE ROUTES
// ══════════════════════════════════════════════════════════════

app.get('/api/playerfiles', requireAuth, (req, res) => res.json(DB.playerFiles));

app.post('/api/playerfiles', requireAuth, (req, res) => {
  DB.counters.playerFile++;
  const pf = { id: `PF-${DB.counters.playerFile}`,
    date: new Date().toLocaleDateString(), ...req.body };
  DB.playerFiles.push(pf);
  res.json(pf);
});

// ══════════════════════════════════════════════════════════════
//  ADMIN: CREATE ACCOUNT
// ══════════════════════════════════════════════════════════════

app.post('/api/accounts', requireAuth, async (req, res) => {
  const key = req.session.userKey;
  if (USERS[key].role !== 'admin')
    return res.status(403).json({ error: 'Admin only.' });

  const { username, password, role, display, platform } = req.body;
  if (!username || !password || !role || !display)
    return res.status(400).json({ error: 'All fields required.' });

  const newKey = username.trim().toLowerCase();
  if (USERS[newKey]) return res.status(409).json({ error: 'Username already exists.' });
  if (password.length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters.' });

  USERS[newKey] = {
    hash:       await bcrypt.hash(password, 10),
    role,
    display:    display.trim(),
    platform:   platform || 'VRChat',
    online:     false,
    shiftStart: null,
    lastSeen:   null,
  };

  res.json({ ok: true, key: newKey, display: USERS[newKey].display });
});

// GET /api/accounts — admin only, returns safe list (no hashes)
app.get('/api/accounts', requireAuth, (req, res) => {
  const key = req.session.userKey;
  if (USERS[key].role !== 'admin')
    return res.status(403).json({ error: 'Admin only.' });

  const list = Object.entries(USERS).map(([k, v]) => ({
    key: k, display: v.display, role: v.role, platform: v.platform,
    online: v.online, shiftStart: v.shiftStart
  }));
  res.json(list);
});

// ── Catch-all: serve frontend ───────────────────────────────────
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ── Start ───────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`\n✅  CPS MDT server running at http://localhost:${PORT}`);
  console.log(`    Press Ctrl+C to stop.\n`);
  console.log(`  DEFAULT LOGINS (change these in server.js before going live!):`);
  console.log(`    admin    / Admin@CPS1`);
  console.log(`    officer1 / Officer@1`);
  console.log(`    trial1   / Trial@1`);
  console.log(`    judge1   / Judge@1`);
  console.log(`    lawyer1  / Lawyer@1\n`);
});
