const sqlite3 = require("sqlite3").verbose();
const path = require("path");

const dbPath = path.join(__dirname, "data.db");
const db = new sqlite3.Database(dbPath);

db.serialize(() => {
  db.run(
    "CREATE TABLE IF NOT EXISTS submissions (id INTEGER PRIMARY KEY AUTOINCREMENT, qq TEXT NOT NULL, note TEXT, ip TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)"
  );

  db.run(
    "CREATE TABLE IF NOT EXISTS admin_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, admin TEXT, action TEXT, ip TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)"
  );

  db.run(
    "CREATE TABLE IF NOT EXISTS admins (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL)"
  );
});

module.exports = db;

