const sqlite3 = require('sqlite3').verbose();
const path = require('path');

const dbPath = path.resolve(__dirname, 'kinship.db');

const db = new sqlite3.Database(dbPath, (err) => {
    if (err) {
        console.error('Database connection failed:', err.message);
    } else {
        console.log('Connected to SQLite database');
        db.run('PRAGMA foreign_keys = ON;');
        initializeDatabase();
    }
});

function initializeDatabase() {
    db.serialize(() => {

        /* ---------------- USERS ---------------- */

        db.run(`
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL CHECK(length(trim(name)) > 1),
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                avatar_url TEXT,
                created_at TEXT NOT NULL
            )
        `);

        /* ---------------- EXPENSES ---------------- */

        db.run(`
            CREATE TABLE IF NOT EXISTS expenses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                description TEXT NOT NULL CHECK(length(trim(description)) > 1),
                amount REAL NOT NULL CHECK(amount > 0),
                date TEXT NOT NULL,
                category TEXT,
                payer_id INTEGER NOT NULL,
                FOREIGN KEY (payer_id) REFERENCES users(id)
                    ON DELETE CASCADE
            )
        `);

        /* ---------------- EXPENSE SPLITS ---------------- */

        db.run(`
            CREATE TABLE IF NOT EXISTS expense_splits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                expense_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                amount_owed REAL NOT NULL CHECK(amount_owed > 0),

                FOREIGN KEY (expense_id) REFERENCES expenses(id)
                    ON DELETE CASCADE,

                FOREIGN KEY (user_id) REFERENCES users(id)
                    ON DELETE CASCADE
            )
        `);
                /* ---------------- SETTLEMENTS ---------------- */

        db.run(`
            CREATE TABLE IF NOT EXISTS settlements (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                payer_id INTEGER NOT NULL,
                payee_id INTEGER NOT NULL,
                amount REAL NOT NULL CHECK(amount > 0),
                date TEXT NOT NULL,
                method TEXT NOT NULL CHECK(
                    method IN ('venmo', 'cash', 'bank')
                ),

                CHECK (payer_id != payee_id),

                FOREIGN KEY (payer_id) REFERENCES users(id)
                    ON DELETE CASCADE,

                FOREIGN KEY (payee_id) REFERENCES users(id)
                    ON DELETE CASCADE
            )
        `);

        console.log('Database schema created');
    });
}
module.exports = db;