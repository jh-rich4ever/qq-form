const express = require("express");
const session = require("express-session");
const path = require("path");
const bcrypt = require("bcrypt");
const rateLimit = require("express-rate-limit");
const db = require("./db");

const app = express();

function logger(req, res, next) {
  const start = Date.now();
  res.on("finish", () => {
    const ms = Date.now() - start;
    console.log(`${req.ip} ${req.method} ${req.originalUrl} ${res.statusCode} ${ms}ms`);
  });
  next();
}

function requireAdmin(req, res, next) {
  if (req.session && req.session.adminUser) {
    return next();
  }
  return res.status(401).json({ message: "未授权" });
}

const submitLimiter = rateLimit({
  windowMs: 5 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false
});

function validateQQ(qq) {
  return /^\d{5,11}$/.test(qq);
}

function maskQQ(qq) {
  if (!qq) return "";
  if (qq.length <= 4) return "****";
  return qq.slice(0, 3) + "****" + qq.slice(-2);
}

app.use(logger);
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.use(
  session({
    secret: "replace_this_with_strong_secret",
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true }
  })
);

app.use(express.static(path.join(__dirname, "public")));

app.post("/api/qq-submissions", submitLimiter, (req, res) => {
  const { qq, note } = req.body || {};
  if (!validateQQ(qq)) {
    return res.status(400).json({ message: "QQ 号格式不正确" });
  }

  const ip = req.ip;
  const sql = "INSERT INTO submissions (qq, note, ip) VALUES (?, ?, ?)";
  db.run(sql, [qq, note || null, ip], function (err) {
    if (err) {
      console.error("DB insert error", err);
      return res.status(500).json({ message: "服务器错误" });
    }
    return res.status(201).json({ id: this.lastID });
  });
});

app.post("/admin/login", (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) {
    return res.status(400).json({ message: "用户名和密码必填" });
  }
  db.get("SELECT * FROM admins WHERE username = ?", [username], async (err, row) => {
    if (err) return res.status(500).json({ message: "服务器错误" });
    if (!row) return res.status(401).json({ message: "用户名或密码错误" });

    const ok = await bcrypt.compare(password, row.password_hash);
    if (!ok) return res.status(401).json({ message: "用户名或密码错误" });

    req.session.adminUser = username;
    db.run("INSERT INTO admin_logs (admin, action, ip) VALUES (?, ?, ?)", [username, "login", req.ip]);
    res.json({ message: "登录成功" });
  });
});

app.post("/admin/logout", requireAdmin, (req, res) => {
  const adminUser = req.session.adminUser;
  db.run("INSERT INTO admin_logs (admin, action, ip) VALUES (?, ?, ?)", [adminUser, "logout", req.ip]);
  req.session.destroy(() => {
    res.json({ message: "已登出" });
  });
});

app.get("/admin/submissions", requireAdmin, (req, res) => {
  db.all("SELECT id, qq, note, ip, created_at FROM submissions ORDER BY created_at DESC", [], (err, rows) => {
    if (err) return res.status(500).json({ message: "服务器错误" });

    const masked = rows.map((r) => ({
      id: r.id,
      qq_masked: maskQQ(r.qq),
      note: r.note,
      ip: r.ip,
      created_at: r.created_at
    }));

    db.run("INSERT INTO admin_logs (admin, action, ip) VALUES (?, ?, ?)", [
      req.session.adminUser,
      "view_submissions",
      req.ip
    ]);

    res.json(masked);
  });
});

app.get("/admin/export/csv", requireAdmin, (req, res) => {
  db.all("SELECT qq, note, ip, created_at FROM submissions ORDER BY created_at DESC", [], (err, rows) => {
    if (err) return res.status(500).json({ message: "服务器错误" });

    let csv = "qq,note,ip,created_at\n";
    for (const r of rows) {
      const line = [
        `"${r.qq}"`,
        `"${(r.note || "").replace(/"/g, '""')}"`,
        `"${r.ip}"`,
        `"${r.created_at}"`
      ].join(",");
      csv += line + "\n";
    }

    db.run("INSERT INTO admin_logs (admin, action, ip) VALUES (?, ?, ?)", [
      req.session.adminUser,
      "export_csv",
      req.ip
    ]);

    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.setHeader("Content-Disposition", 'attachment; filename="submissions.csv"');
    res.send(csv);
  });
});

const PORT = process.env.PORT || 3000;

if (require.main === module) {
  app.listen(PORT, () => {
    console.log("Server running on http://localhost:" + PORT);
  });
}

module.exports = app;

