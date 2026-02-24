const express = require("express");
const path = require("path");
const fs = require("fs");
const http = require("http");
const session = require("express-session");
const SQLiteStoreFactory = require("connect-sqlite3");
const bcrypt = require("bcryptjs");
const { open } = require("sqlite");
const sqlite3 = require("sqlite3");
const { Server } = require("socket.io");

const app = express();
const server = http.createServer(app);
const io = new Server(server);
const SQLiteStore = SQLiteStoreFactory(session);
const PORT = process.env.PORT || 3000;
const DATA_DIR = path.join(__dirname, "data");
const DB_PATH = path.join(DATA_DIR, "app.db");

let db;

fs.mkdirSync(DATA_DIR, { recursive: true });

app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));

app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

const sessionMiddleware = session({
  store: new SQLiteStore({
    db: "sessions.db",
    dir: DATA_DIR
  }),
  secret: process.env.SESSION_SECRET || "dev-secret-change-me",
  resave: false,
  saveUninitialized: false,
  cookie: {
    maxAge: 1000 * 60 * 60 * 12,
    httpOnly: true,
    sameSite: "lax"
  }
});

app.use(sessionMiddleware);

app.use((req, res, next) => {
  res.locals.currentUser = req.session.user || null;
  res.locals.flash = req.session.flash || null;
  delete req.session.flash;
  next();
});

function setFlash(req, type, message) {
  req.session.flash = { type, message };
}

function parseCheckbox(value) {
  return value === "on" || value === "true" || value === true || value === 1 || value === "1";
}

function computeRiskLevel(payload) {
  let score = 0;

  const durationDays = Number.parseInt(payload.durationDays, 10) || 0;
  if (durationDays >= 14) score += 2;
  if (payload.fever) score += 1;
  if (payload.nightSweats) score += 1;
  if (payload.weightLoss) score += 1;
  if (payload.bloodCoughing) score += 3;

  if (score >= 6) return { score, riskLevel: "alto" };
  if (score >= 3) return { score, riskLevel: "moderado" };
  return { score, riskLevel: "baixo" };
}

function ensureAuth(req, res, next) {
  if (!req.session.user) {
    setFlash(req, "error", "Faca login para acessar a plataforma.");
    return res.redirect("/login");
  }
  return next();
}

function ensureRole(role) {
  return (req, res, next) => {
    if (!req.session.user || req.session.user.role !== role) {
      setFlash(req, "error", "Voce nao tem permissao para acessar essa area.");
      return res.redirect("/dashboard");
    }
    return next();
  };
}

async function getCase(caseId) {
  return db.get(
    `SELECT
      c.*,
      p.name AS patient_name,
      p.email AS patient_email,
      d.name AS doctor_name,
      d.email AS doctor_email
    FROM cases c
    JOIN users p ON p.id = c.patient_id
    LEFT JOIN users d ON d.id = c.doctor_id
    WHERE c.id = ?`,
    [caseId]
  );
}

function canViewCase(user, caseData) {
  if (!user || !caseData) return false;
  if (user.role === "patient") return caseData.patient_id === user.id;
  if (user.role === "doctor") return caseData.doctor_id === user.id || caseData.status === "waiting";
  return false;
}

function canChatInCase(user, caseData) {
  if (!user || !caseData) return false;
  if (user.role === "patient") return caseData.patient_id === user.id;
  if (user.role === "doctor") return caseData.doctor_id === user.id;
  return false;
}

async function getMessages(caseId) {
  return db.all(
    `SELECT
      m.id,
      m.content,
      m.created_at,
      u.id AS sender_id,
      u.name AS sender_name,
      u.role AS sender_role
    FROM messages m
    JOIN users u ON u.id = m.sender_id
    WHERE m.case_id = ?
    ORDER BY m.created_at ASC`,
    [caseId]
  );
}

async function getNotes(caseId) {
  return db.all(
    `SELECT
      n.id,
      n.note,
      n.created_at,
      u.name AS doctor_name
    FROM case_notes n
    JOIN users u ON u.id = n.doctor_id
    WHERE n.case_id = ?
    ORDER BY n.created_at DESC`,
    [caseId]
  );
}

async function initDb() {
  db = await open({
    filename: DB_PATH,
    driver: sqlite3.Database
  });

  await db.exec(`
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('patient', 'doctor')),
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS cases (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      patient_id INTEGER NOT NULL,
      doctor_id INTEGER,
      status TEXT NOT NULL DEFAULT 'waiting' CHECK (status IN ('waiting', 'active', 'closed')),
      symptoms TEXT NOT NULL,
      duration_days INTEGER NOT NULL DEFAULT 0,
      fever INTEGER NOT NULL DEFAULT 0,
      night_sweats INTEGER NOT NULL DEFAULT 0,
      weight_loss INTEGER NOT NULL DEFAULT 0,
      blood_coughing INTEGER NOT NULL DEFAULT 0,
      risk_level TEXT NOT NULL DEFAULT 'baixo' CHECK (risk_level IN ('baixo', 'moderado', 'alto')),
      risk_score INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (patient_id) REFERENCES users (id) ON DELETE CASCADE,
      FOREIGN KEY (doctor_id) REFERENCES users (id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      case_id INTEGER NOT NULL,
      sender_id INTEGER NOT NULL,
      content TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (case_id) REFERENCES cases (id) ON DELETE CASCADE,
      FOREIGN KEY (sender_id) REFERENCES users (id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS case_notes (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      case_id INTEGER NOT NULL,
      doctor_id INTEGER NOT NULL,
      note TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (case_id) REFERENCES cases (id) ON DELETE CASCADE,
      FOREIGN KEY (doctor_id) REFERENCES users (id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_cases_status ON cases (status);
    CREATE INDEX IF NOT EXISTS idx_cases_doctor_id ON cases (doctor_id);
    CREATE INDEX IF NOT EXISTS idx_cases_patient_id ON cases (patient_id);
    CREATE INDEX IF NOT EXISTS idx_messages_case_id ON messages (case_id);
  `);
}

app.get("/", (req, res) => {
  if (req.session.user) return res.redirect("/dashboard");
  return res.render("index", { pageTitle: "Trabalho" });
});

app.get("/register", (req, res) => {
  if (req.session.user) return res.redirect("/dashboard");
  return res.render("register", { pageTitle: "Criar conta" });
});

app.post("/register", async (req, res) => {
  const { name, email, password, role } = req.body;
  const normalizedEmail = String(email || "").trim().toLowerCase();
  const safeName = String(name || "").trim();
  const safeRole = String(role || "").trim();

  if (!safeName || !normalizedEmail || !password || !["patient", "doctor"].includes(safeRole)) {
    setFlash(req, "error", "Preencha todos os campos corretamente.");
    return res.redirect("/register");
  }

  if (password.length < 6) {
    setFlash(req, "error", "A senha precisa ter pelo menos 6 caracteres.");
    return res.redirect("/register");
  }

  const existing = await db.get("SELECT id FROM users WHERE email = ?", [normalizedEmail]);
  if (existing) {
    setFlash(req, "error", "Esse e-mail ja esta em uso.");
    return res.redirect("/register");
  }

  const passwordHash = await bcrypt.hash(password, 10);
  await db.run(
    "INSERT INTO users (name, email, password_hash, role) VALUES (?, ?, ?, ?)",
    [safeName, normalizedEmail, passwordHash, safeRole]
  );

  setFlash(req, "success", "Conta criada com sucesso. Agora faca login.");
  return res.redirect("/login");
});

app.get("/login", (req, res) => {
  if (req.session.user) return res.redirect("/dashboard");
  return res.render("login", { pageTitle: "Entrar" });
});

app.post("/login", async (req, res) => {
  const { email, password } = req.body;
  const normalizedEmail = String(email || "").trim().toLowerCase();

  const user = await db.get("SELECT * FROM users WHERE email = ?", [normalizedEmail]);
  if (!user) {
    setFlash(req, "error", "Credenciais invalidas.");
    return res.redirect("/login");
  }

  const validPassword = await bcrypt.compare(password || "", user.password_hash);
  if (!validPassword) {
    setFlash(req, "error", "Credenciais invalidas.");
    return res.redirect("/login");
  }

  req.session.user = {
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role
  };

  setFlash(req, "success", "Login realizado com sucesso.");
  return res.redirect("/dashboard");
});

app.post("/logout", ensureAuth, (req, res) => {
  req.session.destroy(() => {
    res.redirect("/login");
  });
});

app.get("/dashboard", ensureAuth, async (req, res) => {
  const user = req.session.user;

  if (user.role === "patient") {
    const cases = await db.all(
      `SELECT
        c.*,
        d.name AS doctor_name
      FROM cases c
      LEFT JOIN users d ON d.id = c.doctor_id
      WHERE c.patient_id = ?
      ORDER BY c.updated_at DESC`,
      [user.id]
    );

    return res.render("dashboard-patient", {
      pageTitle: "Painel do paciente",
      cases
    });
  }

  const waitingCases = await db.all(
    `SELECT
      c.*,
      p.name AS patient_name
    FROM cases c
    JOIN users p ON p.id = c.patient_id
    WHERE c.status = 'waiting'
    ORDER BY c.created_at ASC`
  );

  const assignedCases = await db.all(
    `SELECT
      c.*,
      p.name AS patient_name
    FROM cases c
    JOIN users p ON p.id = c.patient_id
    WHERE c.doctor_id = ?
    ORDER BY c.updated_at DESC`,
    [user.id]
  );

  return res.render("dashboard-doctor", {
    pageTitle: "Painel do medico",
    waitingCases,
    assignedCases
  });
});

app.get("/cases/new", ensureAuth, ensureRole("patient"), (req, res) => {
  return res.render("patient-new-case", { pageTitle: "Relatar sintomas" });
});

app.post("/cases", ensureAuth, ensureRole("patient"), async (req, res) => {
  const durationDays = Number.parseInt(req.body.duration_days, 10) || 0;
  const symptomText = String(req.body.symptoms || "").trim();
  const fever = parseCheckbox(req.body.fever);
  const nightSweats = parseCheckbox(req.body.night_sweats);
  const weightLoss = parseCheckbox(req.body.weight_loss);
  const bloodCoughing = parseCheckbox(req.body.blood_coughing);

  if (!symptomText || symptomText.length < 15) {
    setFlash(req, "error", "Descreva os sintomas com pelo menos 15 caracteres.");
    return res.redirect("/cases/new");
  }

  const risk = computeRiskLevel({
    durationDays,
    fever,
    nightSweats,
    weightLoss,
    bloodCoughing
  });

  const result = await db.run(
    `INSERT INTO cases (
      patient_id,
      symptoms,
      duration_days,
      fever,
      night_sweats,
      weight_loss,
      blood_coughing,
      risk_level,
      risk_score
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      req.session.user.id,
      symptomText,
      durationDays,
      fever ? 1 : 0,
      nightSweats ? 1 : 0,
      weightLoss ? 1 : 0,
      bloodCoughing ? 1 : 0,
      risk.riskLevel,
      risk.score
    ]
  );

  setFlash(req, "success", "Caso criado. Aguarde um medico assumir o atendimento.");
  return res.redirect(`/cases/${result.lastID}`);
});

app.get("/cases/:id", ensureAuth, async (req, res) => {
  const caseId = Number.parseInt(req.params.id, 10);
  if (!Number.isInteger(caseId)) return res.status(404).send("Caso nao encontrado.");

  const caseData = await getCase(caseId);
  if (!caseData) return res.status(404).send("Caso nao encontrado.");

  if (!canViewCase(req.session.user, caseData)) {
    return res.status(403).send("Acesso negado.");
  }

  const [messages, notes] = await Promise.all([getMessages(caseId), getNotes(caseId)]);
  const canChat = canChatInCase(req.session.user, caseData);

  return res.render("case-detail", {
    pageTitle: `Caso #${caseData.id}`,
    caseData,
    messages,
    notes,
    canChat
  });
});

app.post("/cases/:id/accept", ensureAuth, ensureRole("doctor"), async (req, res) => {
  const caseId = Number.parseInt(req.params.id, 10);
  const caseData = await getCase(caseId);

  if (!caseData) {
    setFlash(req, "error", "Caso nao encontrado.");
    return res.redirect("/dashboard");
  }

  if (caseData.status !== "waiting") {
    setFlash(req, "error", "Esse caso ja foi assumido por outro medico.");
    return res.redirect(`/cases/${caseId}`);
  }

  await db.run(
    `UPDATE cases
     SET doctor_id = ?, status = 'active', updated_at = CURRENT_TIMESTAMP
     WHERE id = ?`,
    [req.session.user.id, caseId]
  );

  setFlash(req, "success", "Atendimento assumido. Chat privado liberado.");
  return res.redirect(`/cases/${caseId}`);
});

app.post("/cases/:id/close", ensureAuth, ensureRole("doctor"), async (req, res) => {
  const caseId = Number.parseInt(req.params.id, 10);
  const caseData = await getCase(caseId);

  if (!caseData || caseData.doctor_id !== req.session.user.id) {
    setFlash(req, "error", "Voce nao pode encerrar esse caso.");
    return res.redirect("/dashboard");
  }

  await db.run(
    `UPDATE cases
     SET status = 'closed', updated_at = CURRENT_TIMESTAMP
     WHERE id = ?`,
    [caseId]
  );

  setFlash(req, "success", "Caso encerrado.");
  return res.redirect(`/cases/${caseId}`);
});

app.post("/cases/:id/notes", ensureAuth, ensureRole("doctor"), async (req, res) => {
  const caseId = Number.parseInt(req.params.id, 10);
  const note = String(req.body.note || "").trim();
  const caseData = await getCase(caseId);

  if (!caseData || caseData.doctor_id !== req.session.user.id) {
    setFlash(req, "error", "Voce nao pode adicionar nota nesse caso.");
    return res.redirect("/dashboard");
  }

  if (!note || note.length < 5) {
    setFlash(req, "error", "A nota precisa ter pelo menos 5 caracteres.");
    return res.redirect(`/cases/${caseId}`);
  }

  await db.run("INSERT INTO case_notes (case_id, doctor_id, note) VALUES (?, ?, ?)", [
    caseId,
    req.session.user.id,
    note
  ]);
  await db.run("UPDATE cases SET updated_at = CURRENT_TIMESTAMP WHERE id = ?", [caseId]);

  setFlash(req, "success", "Nota clinica registrada.");
  return res.redirect(`/cases/${caseId}`);
});

app.get("/api/cases/:id/messages", ensureAuth, async (req, res) => {
  const caseId = Number.parseInt(req.params.id, 10);
  const caseData = await getCase(caseId);

  if (!caseData || !canChatInCase(req.session.user, caseData)) {
    return res.status(403).json({ error: "Acesso negado." });
  }

  const messages = await getMessages(caseId);
  return res.json({ messages });
});

function wrapSocketMiddleware(middleware) {
  return (socket, next) => middleware(socket.request, {}, next);
}

io.use(wrapSocketMiddleware(sessionMiddleware));

io.on("connection", (socket) => {
  const user = socket.request.session?.user;
  if (!user) {
    socket.disconnect();
    return;
  }

  socket.on("join_case", async ({ caseId }) => {
    const safeCaseId = Number.parseInt(caseId, 10);
    const caseData = await getCase(safeCaseId);

    if (!caseData || !canChatInCase(user, caseData)) {
      socket.emit("chat_error", "Sem permissao para esse chat.");
      return;
    }

    socket.join(`case_${safeCaseId}`);
    socket.emit("joined_case", { caseId: safeCaseId });
  });

  socket.on("send_message", async ({ caseId, content }) => {
    const safeCaseId = Number.parseInt(caseId, 10);
    const safeContent = String(content || "").trim();
    const caseData = await getCase(safeCaseId);

    if (!caseData || !canChatInCase(user, caseData)) {
      socket.emit("chat_error", "Sem permissao para enviar mensagem.");
      return;
    }

    if (caseData.status === "closed") {
      socket.emit("chat_error", "Caso encerrado. O chat esta bloqueado.");
      return;
    }

    if (!safeContent || safeContent.length > 1000) return;

    const result = await db.run(
      "INSERT INTO messages (case_id, sender_id, content) VALUES (?, ?, ?)",
      [safeCaseId, user.id, safeContent]
    );
    await db.run("UPDATE cases SET updated_at = CURRENT_TIMESTAMP WHERE id = ?", [safeCaseId]);

    const message = await db.get(
      `SELECT
        m.id,
        m.content,
        m.created_at,
        u.id AS sender_id,
        u.name AS sender_name,
        u.role AS sender_role
      FROM messages m
      JOIN users u ON u.id = m.sender_id
      WHERE m.id = ?`,
      [result.lastID]
    );

    io.to(`case_${safeCaseId}`).emit("new_message", message);
  });
});

app.use((req, res) => {
  res.status(404).send("Pagina nao encontrada.");
});

async function start() {
  await initDb();
  server.listen(PORT, () => {
    console.log(`Servidor iniciado em http://localhost:${PORT}`);
  });
}

start().catch((error) => {
  console.error("Falha ao iniciar servidor:", error);
  process.exit(1);
});
