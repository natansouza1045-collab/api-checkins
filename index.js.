const crypto = require("crypto");
const path = require("path");
const express = require("express");
const cors = require("cors");
const rateLimit = require("express-rate-limit");
const { DatabaseSync } = require("node:sqlite");

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const READ_TOKEN = process.env.READ_TOKEN;

if (!READ_TOKEN || READ_TOKEN.length < 16) {
  console.error("Defina READ_TOKEN com pelo menos 16 caracteres.");
  process.exit(1);
}

const db = new DatabaseSync(path.join(__dirname, "checkins.sqlite"));
db.exec(`
  CREATE TABLE IF NOT EXISTS checkins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    received_at TEXT NOT NULL,
    event_id TEXT NOT NULL,
    latitude REAL NOT NULL,
    longitude REAL NOT NULL,
    accuracy_meters INTEGER,
    user_agent TEXT NOT NULL,
    platform TEXT NOT NULL,
    language TEXT NOT NULL,
    screen TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_checkins_event_id ON checkins (event_id);
`);

const insertStmt = db.prepare(`
  INSERT INTO checkins (
    received_at, event_id, latitude, longitude, accuracy_meters,
    user_agent, platform, language, screen
  ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
`);

app.use(cors({ origin: ["https://seu-site.example.com"] }));
app.use(express.json({ limit: "32kb" }));

const writeLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false
});

function requireBearerToken(req, res, next) {
  const header = req.get("authorization") || "";
  const match = header.match(/^Bearer\s+(.+)$/i);
  if (!match) {
    return res.status(401).json({ error: "Token ausente." });
  }

  const provided = Buffer.from(match[1], "utf8");
  const expected = Buffer.from(READ_TOKEN, "utf8");

  if (provided.length !== expected.length || !crypto.timingSafeEqual(provided, expected)) {
    return res.status(403).json({ error: "Token inválido." });
  }
  return next();
}

app.post("/api/checkins", writeLimiter, (req, res) => {
  const { consent, eventId, latitude, longitude, accuracy, device } = req.body || {};

  if (consent !== true) {
    return res.status(400).json({ error: "Consentimento explícito é obrigatório." });
  }
  if (
    typeof latitude !== "number" ||
    typeof longitude !== "number" ||
    latitude < -90 || latitude > 90 ||
    longitude < -180 || longitude > 180
  ) {
    return res.status(400).json({ error: "Coordenadas inválidas." });
  }

  const receivedAt = new Date().toISOString();
  const safeEventId = typeof eventId === "string" && eventId.trim()
    ? eventId.trim().slice(0, 80)
    : "default";
  const accuracyMeters = typeof accuracy === "number" && Number.isFinite(accuracy)
    ? Math.round(accuracy)
    : null;

  const result = insertStmt.run(
    receivedAt,
    safeEventId,
    Number(latitude.toFixed(5)),
    Number(longitude.toFixed(5)),
    accuracyMeters,
    String(req.get("user-agent") || "").slice(0, 300),
    String(device?.platform || "").slice(0, 80),
    String(device?.language || "").slice(0, 32),
    String(device?.screen || "").slice(0, 32)
  );

  return res.status(201).json({ ok: true, id: Number(result.lastInsertRowid) });
});

app.get("/api/checkins", requireBearerToken, (req, res) => {
  const limit = Math.min(Math.max(Number(req.query.limit) || 50, 1), 500);
  const eventId = typeof req.query.eventId === "string" ? req.query.eventId.trim() : "";

  const rows = eventId
    ? db.prepare(`
        SELECT id, received_at, event_id, latitude, longitude, accuracy_meters,
               platform, language, screen
        FROM checkins
        WHERE event_id = ?
        ORDER BY id DESC
        LIMIT ?
      `).all(eventId, limit)
    : db.prepare(`
        SELECT id, received_at, event_id, latitude, longitude, accuracy_meters,
               platform, language, screen
        FROM checkins
        ORDER BY id DESC
        LIMIT ?
      `).all(limit);

  return res.json({ count: rows.length, items: rows });
});

app.listen(PORT, () => console.log(`API SQLite ativa na porta ${PORT}`));
