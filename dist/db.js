"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.initializeDatabase = initializeDatabase;
exports.createUser = createUser;
exports.getUserByEmail = getUserByEmail;
exports.getUserById = getUserById;
exports.enableTwoFactor = enableTwoFactor;
exports.disableTwoFactor = disableTwoFactor;
exports.upsertSessionRow = upsertSessionRow;
exports.getSessionRow = getSessionRow;
exports.deleteSessionRow = deleteSessionRow;
exports.deleteExpiredSessions = deleteExpiredSessions;
const fs_1 = __importDefault(require("fs"));
const path_1 = __importDefault(require("path"));
const sql_js_1 = __importDefault(require("sql.js"));
let database = null;
const dbFilePath = path_1.default.join(process.cwd(), 'app.db');
function ensureDatabase() {
    if (!database) {
        throw new Error('Database has not been initialized.');
    }
    return database;
}
function persistDatabase() {
    const currentDatabase = ensureDatabase();
    const data = currentDatabase.export();
    fs_1.default.writeFileSync(dbFilePath, Buffer.from(data));
}
function executeStatement(sql, parameters = []) {
    const currentDatabase = ensureDatabase();
    const statement = currentDatabase.prepare(sql);
    statement.bind(parameters);
    statement.step();
    statement.free();
}
function queryOne(sql, parameters = []) {
    const currentDatabase = ensureDatabase();
    const statement = currentDatabase.prepare(sql);
    statement.bind(parameters);
    if (!statement.step()) {
        statement.free();
        return undefined;
    }
    const row = statement.getAsObject();
    statement.free();
    return row;
}
async function initializeDatabase() {
    const SQL = await (0, sql_js_1.default)({
        locateFile: (file) => path_1.default.join(process.cwd(), 'node_modules', 'sql.js', 'dist', file),
    });
    if (fs_1.default.existsSync(dbFilePath)) {
        const fileBytes = fs_1.default.readFileSync(dbFilePath);
        database = new SQL.Database(fileBytes);
    }
    else {
        database = new SQL.Database();
    }
    const currentDatabase = ensureDatabase();
    currentDatabase.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      two_factor_secret TEXT,
      two_factor_enabled INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS sessions (
      sid TEXT PRIMARY KEY,
      data TEXT NOT NULL,
      expires INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions (expires);
  `);
    deleteExpiredSessions();
}
function createUser(email, passwordHash) {
    const currentDatabase = ensureDatabase();
    const statement = currentDatabase.prepare('INSERT INTO users (email, password_hash) VALUES (?, ?)');
    statement.run([email, passwordHash]);
    statement.free();
    const id = currentDatabase.exec('SELECT last_insert_rowid() AS id')[0]?.values[0]?.[0];
    persistDatabase();
    return Number(id);
}
function getUserByEmail(email) {
    return queryOne('SELECT id, email, password_hash, two_factor_secret, two_factor_enabled, created_at FROM users WHERE email = ?', [email]);
}
function getUserById(id) {
    return queryOne('SELECT id, email, password_hash, two_factor_secret, two_factor_enabled, created_at FROM users WHERE id = ?', [id]);
}
function enableTwoFactor(userId, secret) {
    executeStatement('UPDATE users SET two_factor_secret = ?, two_factor_enabled = ? WHERE id = ?', [secret, 1, userId]);
    persistDatabase();
}
function disableTwoFactor(userId) {
    executeStatement('UPDATE users SET two_factor_secret = NULL, two_factor_enabled = 0 WHERE id = ?', [userId]);
    persistDatabase();
}
function upsertSessionRow(sid, data, expires) {
    executeStatement('INSERT INTO sessions (sid, data, expires) VALUES (?, ?, ?) ON CONFLICT(sid) DO UPDATE SET data = excluded.data, expires = excluded.expires', [sid, data, expires]);
    persistDatabase();
}
function getSessionRow(sid) {
    return queryOne('SELECT sid, data, expires FROM sessions WHERE sid = ?', [sid]);
}
function deleteSessionRow(sid) {
    executeStatement('DELETE FROM sessions WHERE sid = ?', [sid]);
    persistDatabase();
}
function deleteExpiredSessions() {
    executeStatement('DELETE FROM sessions WHERE expires < ?', [Date.now()]);
    persistDatabase();
}
