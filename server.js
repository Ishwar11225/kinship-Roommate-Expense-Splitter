const express = require('express');
const bodyParser = require('body-parser');
const cors = require('cors');
const path = require('path');
const bcrypt = require('bcrypt');
const session = require('express-session');
const db = require('./database');

const app = express();
const PORT = process.env.PORT || 3000;
const SALT_ROUNDS = 10;

app.use(cors());
app.use(bodyParser.json());
app.use(express.static(__dirname));

app.use(session({
    secret: 'kinship_super_secret_key_change_this',
    resave: false,
    saveUninitialized: false,
    cookie: {
        secure: false,
        httpOnly: true,
        maxAge: 24 * 60 * 60 * 1000
    }
}));

/* ---------------- HELPERS ---------------- */

function dbGet(query, params = []) {
    return new Promise((resolve, reject) => {
        db.get(query, params, (err, row) => {
            if (err) reject(err);
            else resolve(row);
        });
    });
}

function dbAll(query, params = []) {
    return new Promise((resolve, reject) => {
        db.all(query, params, (err, rows) => {
            if (err) reject(err);
            else resolve(rows);
        });
    });
}

function dbRun(query, params = []) {
    return new Promise((resolve, reject) => {
        db.run(query, params, function (err) {
            if (err) reject(err);
            else resolve(this);
        });
    });
}

function requireAuth(req, res, next) {
    if (!req.session.userId) {
        return res.status(401).json({
            error: 'Unauthorized'
        });
    }
    next();
}

function isPositiveNumber(value) {
    return typeof value === 'number' &&
        !isNaN(value) &&
        value > 0;
}

function isValidDate(dateString) {
    return !isNaN(Date.parse(dateString));
}

function isValidEmail(email) {
    return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}
/* ---------------- AUTH ROUTES ---------------- */

app.post('/api/auth/signup', async (req, res) => {
    const { name, email, password } = req.body;

    try {
        if (!name || name.trim().length < 2) {
            return res.status(400).json({
                error: 'Invalid name'
            });
        }

        if (!isValidEmail(email)) {
            return res.status(400).json({
                error: 'Invalid email'
            });
        }

        if (!password || password.length < 6) {
            return res.status(400).json({
                error: 'Password must be at least 6 characters'
            });
        }

        const existingUser = await dbGet(
            'SELECT id FROM users WHERE email = ?',
            [email]
        );

        if (existingUser) {
            return res.status(400).json({
                error: 'Email already registered'
            });
        }

        const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);

        const now = new Date().toISOString();

        const result = await dbRun(`
            INSERT INTO users
            (name, email, password_hash, avatar_url, created_at)
            VALUES (?, ?, ?, ?, ?)
        `, [
            name.trim(),
            email.trim().toLowerCase(),
            passwordHash,
            'https://via.placeholder.com/64',
            now
        ]);

        req.session.userId = result.lastID;

        res.json({
            success: true
        });

    } catch (error) {
        res.status(500).json({
            error: 'Signup failed'
        });
    }
});

app.post('/api/auth/login', async (req, res) => {
    const { email, password } = req.body;

    try {
        if (!isValidEmail(email) || !password) {
            return res.status(400).json({
                error: 'Invalid credentials'
            });
        }

        const user = await dbGet(
            'SELECT * FROM users WHERE email = ?',
            [email.trim().toLowerCase()]
        );

        if (!user) {
            return res.status(400).json({
                error: 'User not found'
            });
        }

        const validPassword = await bcrypt.compare(
            password,
            user.password_hash
        );

        if (!validPassword) {
            return res.status(400).json({
                error: 'Wrong password'
            });
        }

        req.session.userId = user.id;

        res.json({
            success: true
        });

    } catch (error) {
        res.status(500).json({
            error: 'Login failed'
        });
    }
});

app.post('/api/auth/logout', (req, res) => {
    req.session.destroy(() => {
        res.json({
            success: true
        });
    });
});

app.get('/api/auth/me', requireAuth, async (req, res) => {
    try {
        const user = await dbGet(
            'SELECT id, name, email, avatar_url FROM users WHERE id = ?',
            [req.session.userId]
        );

        res.json(user);

    } catch (error) {
        res.status(500).json({
            error: 'Failed to fetch user'
        });
    }
});
/* ---------------- USERS ---------------- */

app.get('/api/users', requireAuth, async (req, res) => {
    try {
        const users = await dbAll(
            'SELECT id, name, email, avatar_url FROM users WHERE id != ?',
            [req.session.userId]
        );

        res.json(users);

    } catch (error) {
        res.status(500).json({
            error: 'Failed to fetch users'
        });
    }
});

/* ---------------- DASHBOARD SUMMARY ---------------- */

app.get('/api/dashboard/summary', requireAuth, async (req, res) => {
    try {
        const currentUserId = req.session.userId;

        const expenses = await dbAll(`
            SELECT
                e.payer_id,
                es.user_id,
                es.amount_owed
            FROM expenses e
            JOIN expense_splits es
            ON e.id = es.expense_id
        `);

        const settlements = await dbAll(`
            SELECT *
            FROM settlements
        `);

        let totalOwedToYou = 0;
        let totalYouOwe = 0;

        expenses.forEach(expense => {
            if (
                expense.payer_id === currentUserId &&
                expense.user_id !== currentUserId
            ) {
                totalOwedToYou += expense.amount_owed;
            }

            if (
                expense.user_id === currentUserId &&
                expense.payer_id !== currentUserId
            ) {
                totalYouOwe += expense.amount_owed;
            }
        });

        settlements.forEach(settlement => {
            if (settlement.payee_id === currentUserId) {
                totalOwedToYou -= settlement.amount;
            }

            if (settlement.payer_id === currentUserId) {
                totalYouOwe -= settlement.amount;
            }
        });

        res.json({
            totalOwedToYou: Math.max(0, totalOwedToYou),
            totalYouOwe: Math.max(0, totalYouOwe),
            upcomingBills: 0
        });

    } catch (error) {
        res.status(500).json({
            error: 'Failed to load dashboard'
        });
    }
});

/* ---------------- ACTIVITY ---------------- */

app.get('/api/activity', requireAuth, async (req, res) => {
    try {
        const rows = await dbAll(`
            SELECT
                e.id,
                e.description,
                e.amount,
                e.date,
                e.category,
                u.name AS payer_name
            FROM expenses e
            JOIN users u
            ON e.payer_id = u.id
            ORDER BY e.date DESC, e.id DESC
            LIMIT 10
        `);

        res.json(rows);

    } catch (error) {
        res.status(500).json({
            error: 'Failed to fetch activity'
        });
    }
});
/* ---------------- BALANCES ---------------- */

app.get('/api/balances', requireAuth, async (req, res) => {
    try {
        const currentUserId = req.session.userId;

        const expenses = await dbAll(`
            SELECT
                e.id,
                e.description,
                e.date,
                e.payer_id,
                es.user_id,
                es.amount_owed,
                payer.name AS payer_name,
                borrower.name AS borrower_name
            FROM expenses e
            JOIN expense_splits es
            ON e.id = es.expense_id
            JOIN users payer
            ON payer.id = e.payer_id
            JOIN users borrower
            ON borrower.id = es.user_id
        `);

        const settlements = await dbAll(`
            SELECT *
            FROM settlements
        `);

        const balances = {};

        expenses.forEach(row => {
            if (
                row.payer_id === currentUserId &&
                row.user_id !== currentUserId
            ) {
                const uid = row.user_id;

                if (!balances[uid]) {
                    balances[uid] = {
                        user: {
                            id: uid,
                            name: row.borrower_name
                        },
                        amount: 0
                    };
                }

                balances[uid].amount += row.amount_owed;
            }

            if (
                row.user_id === currentUserId &&
                row.payer_id !== currentUserId
            ) {
                const uid = row.payer_id;

                if (!balances[uid]) {
                    balances[uid] = {
                        user: {
                            id: uid,
                            name: row.payer_name
                        },
                        amount: 0
                    };
                }

                balances[uid].amount -= row.amount_owed;
            }
        });

        settlements.forEach(settlement => {
            if (settlement.payee_id === currentUserId) {
                const uid = settlement.payer_id;
                if (balances[uid]) {
                    balances[uid].amount -= settlement.amount;
                }
            }

            if (settlement.payer_id === currentUserId) {
                const uid = settlement.payee_id;
                if (balances[uid]) {
                    balances[uid].amount += settlement.amount;
                }
            }
        });

        res.json(Object.values(balances));

    } catch (error) {
        res.status(500).json({
            error: 'Failed to fetch balances'
        });
    }
});
/* ---------------- ADD EXPENSE ---------------- */

app.post('/api/expenses', requireAuth, async (req, res) => {
    const currentUserId = req.session.userId;
    const { description, amount, date, category, splits } = req.body;

    try {
        if (
            !description ||
            typeof description !== 'string' ||
            description.trim().length < 2
        ) {
            return res.status(400).json({
                error: 'Invalid description'
            });
        }

        if (!isPositiveNumber(amount)) {
            return res.status(400).json({
                error: 'Amount must be positive'
            });
        }

        if (!isValidDate(date)) {
            return res.status(400).json({
                error: 'Invalid date'
            });
        }

        if (!Array.isArray(splits) || splits.length === 0) {
            return res.status(400).json({
                error: 'Splits required'
            });
        }

        let splitTotal = 0;

        for (const split of splits) {
            if (
                !split.user_id ||
                !isPositiveNumber(split.amount)
            ) {
                return res.status(400).json({
                    error: 'Invalid split data'
                });
            }

            if (split.user_id === currentUserId) {
                return res.status(400).json({
                    error: 'Cannot split with yourself'
                });
            }

            const targetUser = await dbGet(
                'SELECT id FROM users WHERE id = ?',
                [split.user_id]
            );

            if (!targetUser) {
                return res.status(400).json({
                    error: 'Invalid user in split'
                });
            }

            splitTotal += split.amount;
        }

    if (splitTotal <= 0 || splitTotal > amount) {
    return res.status(400).json({
        error: 'Split total cannot exceed expense amount'
    });
}

        await dbRun('BEGIN TRANSACTION');

        const expenseResult = await dbRun(`
            INSERT INTO expenses
            (description, amount, date, category, payer_id)
            VALUES (?, ?, ?, ?, ?)
        `, [
            description.trim(),
            amount,
            date,
            category || null,
            currentUserId
        ]);

        for (const split of splits) {
            await dbRun(`
                INSERT INTO expense_splits
                (expense_id, user_id, amount_owed)
                VALUES (?, ?, ?)
            `, [
                expenseResult.lastID,
                split.user_id,
                split.amount
            ]);
        }

        await dbRun('COMMIT');

        res.json({
            success: true,
            expenseId: expenseResult.lastID
        });

    } catch (error) {
        try {
            await dbRun('ROLLBACK');
        } catch {}

        res.status(500).json({
            error: 'Failed to add expense'
        });
    }
});
/* ---------------- SETTLEMENTS ---------------- */

app.post('/api/settlements', requireAuth, async (req, res) => {
    const currentUserId = req.session.userId;
    const { payee_id, amount, method } = req.body;

    try {
        if (!payee_id || payee_id === currentUserId) {
            return res.status(400).json({
                error: 'Invalid payee'
            });
        }

        if (!isPositiveNumber(amount)) {
            return res.status(400).json({
                error: 'Amount must be positive'
            });
        }

        const validMethods = ['venmo', 'cash', 'bank'];

        if (!validMethods.includes(method)) {
            return res.status(400).json({
                error: 'Invalid payment method'
            });
        }

        const payee = await dbGet(
            'SELECT id FROM users WHERE id = ?',
            [payee_id]
        );

        if (!payee) {
            return res.status(400).json({
                error: 'Payee not found'
            });
        }

        const balances = await dbAll(`
            SELECT
                e.payer_id,
                es.user_id,
                es.amount_owed
            FROM expenses e
            JOIN expense_splits es
            ON e.id = es.expense_id
        `);

        const settlements = await dbAll(`
            SELECT *
            FROM settlements
        `);

        let currentDebt = 0;

        balances.forEach(row => {
            if (
                row.payer_id === payee_id &&
                row.user_id === currentUserId
            ) {
                currentDebt += row.amount_owed;
            }
        });

        settlements.forEach(row => {
            if (
                row.payer_id === currentUserId &&
                row.payee_id === payee_id
            ) {
                currentDebt -= row.amount;
            }
        });

        if (amount > currentDebt) {
            return res.status(400).json({
                error: 'Payment exceeds debt'
            });
        }

        const today = new Date().toISOString().split('T')[0];

        const result = await dbRun(`
            INSERT INTO settlements
            (payer_id, payee_id, amount, date, method)
            VALUES (?, ?, ?, ?, ?)
        `, [
            currentUserId,
            payee_id,
            amount,
            today,
            method
        ]);

        res.json({
            success: true,
            settlementId: result.lastID
        });

    } catch (error) {
        res.status(500).json({
            error: 'Failed to record settlement'
        });
    }
});
/* ---------------- PAGE ROUTES ---------------- */

app.get('/', (req, res) => {
    if (!req.session.userId) {
        return res.redirect('/login.html');
    }

    res.sendFile(
        path.join(__dirname, 'kinship_dashboard', 'code.html')
    );
});

app.get('/login.html', (req, res) => {
    res.sendFile(
        path.join(__dirname, 'login.html')
    );
});

app.get('/signup.html', (req, res) => {
    res.sendFile(
        path.join(__dirname, 'signup.html')
    );
});

/* ---------------- START SERVER ---------------- */

app.listen(PORT, () => {
    console.log(`Server running on http://localhost:${PORT}`);
});
