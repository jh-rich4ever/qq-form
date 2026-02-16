const bcrypt = require('bcrypt');
const db = require('./db');

(async () => {
  try {
    const username = 'admin';
    const password = 'admin123';
    const passwordHash = await bcrypt.hash(password, 10);

    db.run(
      `INSERT INTO admins (username, password_hash) VALUES (?, ?)`,
      [username, passwordHash],
      function (err) {
        if (err) {
          console.error('插入管理员失败:', err.message);
        } else {
          console.log('✅ 管理员账号创建成功！');
          console.log('用户名:', username);
          console.log('密码:', password);
        }
        db.close();
      }
    );
  } catch (err) {
    console.error('错误:', err);
  }
})();

