const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');

const dbFile = process.env.DB_FILE || './users.db';

const db = new sqlite3.Database(dbFile, (err) => {
  if (err) {
    console.error('DB open error:', err);
    process.exit(1);
  }
  console.log('Connected to', dbFile);
});

db.serialize(() => {
  db.run('DROP TABLE IF EXISTS users;');
  db.run('DROP TABLE IF EXISTS refresh_tokens;');

  db.run(`
    CREATE TABLE users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      role TEXT NOT NULL
    );
  `);

  db.run(`
    CREATE TABLE refresh_tokens (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL,
      token_hash TEXT NOT NULL,
      expires_at INTEGER NOT NULL
    );
  `);

  const insert = db.prepare('INSERT INTO users (username,password,role) VALUES (?,?,?)');

  const users = [
    { u: 'alice', p: 'alicepass', r: 'user' },
    { u: 'admin', p: 'adminpass', r: 'admin' }
  ];

  for (const usr of users) {
    const hash = bcrypt.hashSync(usr.p, 10);
    insert.run(usr.u, hash, usr.r);
  }

  insert.finalize((err) => {
    if (err) {
      console.error('Insert finalize error:', err);
    } else {
      console.log('users table created with sample accounts:');
      console.log('   - alice / alicepass (role: user)');
      console.log('   - admin / adminpass (role: admin)');
    }

    db.close((cerr) => {
      if (cerr) {
        console.error('Error closing DB:', cerr);
        process.exit(1);
      } else {
        console.log('Database closed.');
      }
    });
  });
});