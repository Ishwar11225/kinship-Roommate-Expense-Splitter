require('dotenv').config();
const https = require('https');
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
    secret: process.env.SESSION_SECRET || 'kinship_dev_secret_change_in_production',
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
            return res.status(400).json({ error: 'Invalid name' });
        }

        if (!isValidEmail(email)) {
            return res.status(400).json({ error: 'Invalid email' });
        }

        if (!password || password.length < 6) {
            return res.status(400).json({ error: 'Password must be at least 6 characters' });
        }

        const existingUser = await dbGet(
            'SELECT id FROM users WHERE email = ?',
            [email]
        );

        if (existingUser) {
            return res.status(400).json({ error: 'Email already registered' });
        }

        const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);
        const now = new Date().toISOString();

        const result = await dbRun(`
            INSERT INTO users (name, email, password_hash, avatar_url, created_at)
            VALUES (?, ?, ?, ?, ?)
        `, [
            name.trim(),
            email.trim().toLowerCase(),
            passwordHash,
            'https://ui-avatars.com/api/?name=' + encodeURIComponent(name.trim()) + '&background=2563eb&color=fff',
            now
        ]);

        req.session.userId = result.lastID;

        res.json({ success: true });

    } catch (error) {
        res.status(500).json({ error: 'Signup failed' });
    }
});

app.post('/api/auth/login', async (req, res) => {
    const { email, password } = req.body;

    try {
        if (!isValidEmail(email) || !password) {
            return res.status(400).json({ error: 'Invalid credentials' });
        }

        const user = await dbGet(
            'SELECT * FROM users WHERE email = ?',
            [email.trim().toLowerCase()]
        );

        if (!user) {
            return res.status(400).json({ error: 'User not found' });
        }

        const validPassword = await bcrypt.compare(password, user.password_hash);

        if (!validPassword) {
            return res.status(400).json({ error: 'Wrong password' });
        }

        req.session.userId = user.id;

        res.json({ success: true });

    } catch (error) {
        res.status(500).json({ error: 'Login failed' });
    }
});

app.post('/api/auth/logout', (req, res) => {
    req.session.destroy(() => {
        res.json({ success: true });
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
        res.status(500).json({ error: 'Failed to fetch user' });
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
        res.status(500).json({ error: 'Failed to fetch users' });
    }
});

/* ---------------- DASHBOARD SUMMARY ---------------- */

app.get('/api/dashboard/summary', requireAuth, async (req, res) => {
    try {
        const currentUserId = req.session.userId;

        // Only fetch expenses involving the current user
        const expenses = await dbAll(`
            SELECT e.payer_id, es.user_id, es.amount_owed
            FROM expenses e
            JOIN expense_splits es ON e.id = es.expense_id
            WHERE e.payer_id = ? OR es.user_id = ?
        `, [currentUserId, currentUserId]);

        // Only fetch settlements involving the current user
        const settlements = await dbAll(`
            SELECT * FROM settlements
            WHERE payer_id = ? OR payee_id = ?
        `, [currentUserId, currentUserId]);

        let totalOwedToYou = 0;
        let totalYouOwe = 0;

        expenses.forEach(expense => {
            if (expense.payer_id === currentUserId && expense.user_id !== currentUserId) {
                totalOwedToYou += expense.amount_owed;
            }
            if (expense.user_id === currentUserId && expense.payer_id !== currentUserId) {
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
        res.status(500).json({ error: 'Failed to load dashboard' });
    }
});

/* ---------------- ACTIVITY ---------------- */

app.get('/api/activity', requireAuth, async (req, res) => {
    try {
        const currentUserId = req.session.userId;

        // Only show expenses where the current user is the payer OR a participant
        const rows = await dbAll(`
            SELECT DISTINCT
                e.id,
                e.description,
                e.amount,
                e.date,
                e.category,
                u.name AS payer_name
            FROM expenses e
            JOIN users u ON e.payer_id = u.id
            LEFT JOIN expense_splits es ON e.id = es.expense_id
            WHERE e.payer_id = ? OR es.user_id = ?
            ORDER BY e.date DESC, e.id DESC
            LIMIT 10
        `, [currentUserId, currentUserId]);

        res.json(rows);

    } catch (error) {
        res.status(500).json({ error: 'Failed to fetch activity' });
    }
});

/* ---------------- BALANCES ---------------- */

app.get('/api/balances', requireAuth, async (req, res) => {
    try {
        const currentUserId = req.session.userId;

        const expenses = await dbAll(`
            SELECT
                e.payer_id,
                es.user_id,
                es.amount_owed,
                u_payer.name AS payer_name,
                u_borrower.name AS borrower_name
            FROM expenses e
            JOIN expense_splits es ON e.id = es.expense_id
            JOIN users u_payer ON e.payer_id = u_payer.id
            JOIN users u_borrower ON es.user_id = u_borrower.id
            WHERE e.payer_id = ? OR es.user_id = ?
        `, [currentUserId, currentUserId]);

        const settlements = await dbAll(`
            SELECT * FROM settlements
            WHERE payer_id = ? OR payee_id = ?
        `, [currentUserId, currentUserId]);

        const balances = {};

        expenses.forEach(row => {
            if (row.payer_id === currentUserId && row.user_id !== currentUserId) {
                const uid = row.user_id;
                if (!balances[uid]) {
                    balances[uid] = { user: { id: uid, name: row.borrower_name }, amount: 0 };
                }
                balances[uid].amount += row.amount_owed;
            }

            if (row.user_id === currentUserId && row.payer_id !== currentUserId) {
                const uid = row.payer_id;
                if (!balances[uid]) {
                    balances[uid] = { user: { id: uid, name: row.payer_name }, amount: 0 };
                }
                balances[uid].amount -= row.amount_owed;
            }
        });

        settlements.forEach(settlement => {
            if (settlement.payee_id === currentUserId) {
                const uid = settlement.payer_id;
                if (balances[uid]) balances[uid].amount -= settlement.amount;
            }
            if (settlement.payer_id === currentUserId) {
                const uid = settlement.payee_id;
                if (balances[uid]) balances[uid].amount += settlement.amount;
            }
        });

        res.json(Object.values(balances));

    } catch (error) {
        res.status(500).json({ error: 'Failed to fetch balances' });
    }
});

/* ---------------- ADD EXPENSE ---------------- */

app.post('/api/expenses', requireAuth, async (req, res) => {
    const currentUserId = req.session.userId;
    const { description, amount, date, category, splits } = req.body;

    try {
        if (!description || typeof description !== 'string' || description.trim().length < 2) {
            return res.status(400).json({ error: 'Invalid description' });
        }

        if (!isPositiveNumber(amount)) {
            return res.status(400).json({ error: 'Amount must be positive' });
        }

        if (!isValidDate(date)) {
            return res.status(400).json({ error: 'Invalid date' });
        }

        if (!Array.isArray(splits) || splits.length === 0) {
            return res.status(400).json({ error: 'Splits required' });
        }

        let splitTotal = 0;

        for (const split of splits) {
            if (!split.user_id || !isPositiveNumber(split.amount)) {
                return res.status(400).json({ error: 'Invalid split data' });
            }

            if (split.user_id === currentUserId) {
                return res.status(400).json({ error: 'Cannot split with yourself' });
            }

            const targetUser = await dbGet('SELECT id FROM users WHERE id = ?', [split.user_id]);

            if (!targetUser) {
                return res.status(400).json({ error: 'Invalid user in split' });
            }

            splitTotal += split.amount;
        }

        if (splitTotal <= 0 || splitTotal > amount) {
            return res.status(400).json({ error: 'Split total cannot exceed expense amount' });
        }

        await dbRun('BEGIN TRANSACTION');

        const expenseResult = await dbRun(`
            INSERT INTO expenses (description, amount, date, category, payer_id)
            VALUES (?, ?, ?, ?, ?)
        `, [description.trim(), amount, date, category || null, currentUserId]);

        for (const split of splits) {
            await dbRun(`
                INSERT INTO expense_splits (expense_id, user_id, amount_owed)
                VALUES (?, ?, ?)
            `, [expenseResult.lastID, split.user_id, split.amount]);
        }

        await dbRun('COMMIT');

        res.json({ success: true, expenseId: expenseResult.lastID });

    } catch (error) {
        try { await dbRun('ROLLBACK'); } catch {}
        res.status(500).json({ error: 'Failed to add expense' });
    }
});

/* ---------------- SETTLEMENTS ---------------- */

app.post('/api/settlements', requireAuth, async (req, res) => {
    const currentUserId = req.session.userId;
    const { payee_id, amount, method } = req.body;

    try {
        if (!payee_id || payee_id === currentUserId) {
            return res.status(400).json({ error: 'Invalid payee' });
        }

        if (!isPositiveNumber(amount)) {
            return res.status(400).json({ error: 'Amount must be positive' });
        }

        const validMethods = ['venmo', 'cash', 'bank'];

        if (!validMethods.includes(method)) {
            return res.status(400).json({ error: 'Invalid payment method' });
        }

        const payee = await dbGet('SELECT id FROM users WHERE id = ?', [payee_id]);

        if (!payee) {
            return res.status(400).json({ error: 'Payee not found' });
        }

        const balanceRows = await dbAll(`
            SELECT e.payer_id, es.user_id, es.amount_owed
            FROM expenses e
            JOIN expense_splits es ON e.id = es.expense_id
            WHERE (e.payer_id = ? AND es.user_id = ?) OR (e.payer_id = ? AND es.user_id = ?)
        `, [payee_id, currentUserId, currentUserId, payee_id]);

        const settlementsRows = await dbAll(`
            SELECT * FROM settlements
            WHERE (payer_id = ? AND payee_id = ?) OR (payer_id = ? AND payee_id = ?)
        `, [currentUserId, payee_id, payee_id, currentUserId]);

        let currentDebt = 0;

        balanceRows.forEach(row => {
            if (row.payer_id === payee_id && row.user_id === currentUserId) {
                currentDebt += row.amount_owed;
            }
        });

        settlementsRows.forEach(row => {
            if (row.payer_id === currentUserId && row.payee_id === payee_id) {
                currentDebt -= row.amount;
            }
        });

        if (amount > currentDebt + 0.01) { // small tolerance for float precision
            return res.status(400).json({ error: 'Payment exceeds debt' });
        }

        const today = new Date().toISOString().split('T')[0];

        const result = await dbRun(`
            INSERT INTO settlements (payer_id, payee_id, amount, date, method)
            VALUES (?, ?, ?, ?, ?)
        `, [currentUserId, payee_id, amount, today, method]);

        res.json({ success: true, settlementId: result.lastID });

    } catch (error) {
        res.status(500).json({ error: 'Failed to record settlement' });
    }
});

/* ---------------- PAGE ROUTES ---------------- */

app.get('/', (req, res) => {
    if (!req.session.userId) {
        return res.redirect('/login.html');
    }
    res.sendFile(path.join(__dirname, 'kinship_dashboard', 'code.html'));
});

app.get('/login.html', (req, res) => {
    res.sendFile(path.join(__dirname, 'login.html'));
});

app.get('/signup.html', (req, res) => {
    res.sendFile(path.join(__dirname, 'signup.html'));
});
/* ---------------- OPENROUTER AI CHAT ROUTE ---------------- */

app.post('/api/ai/chat', requireAuth, async (req, res) => {
    const { message } = req.body;
    const currentUserId = req.session.userId;

    if (!message || typeof message !== 'string' || message.trim().length === 0) {
        return res.status(400).json({ error: 'Message is required' });
    }

    try {
        const balanceRows = await dbAll(`
            SELECT
                e.payer_id, es.user_id, es.amount_owed,
                u_payer.name AS payer_name,
                u_borrower.name AS borrower_name
            FROM expenses e
            JOIN expense_splits es ON e.id = es.expense_id
            JOIN users u_payer ON e.payer_id = u_payer.id
            JOIN users u_borrower ON es.user_id = u_borrower.id
            WHERE e.payer_id = ? OR es.user_id = ?
        `, [currentUserId, currentUserId]);

        const settlements = await dbAll(`
            SELECT * FROM settlements
            WHERE payer_id = ? OR payee_id = ?
        `, [currentUserId, currentUserId]);

        const activity = await dbAll(`
            SELECT DISTINCT e.description, e.amount, e.date, e.category, u.name AS payer_name
            FROM expenses e
            JOIN users u ON e.payer_id = u.id
            LEFT JOIN expense_splits es ON e.id = es.expense_id
            WHERE e.payer_id = ? OR es.user_id = ?
            ORDER BY e.date DESC LIMIT 10
        `, [currentUserId, currentUserId]);

        // Calculate per-person balances
        const balances = {};
        balanceRows.forEach(row => {
            if (row.payer_id === currentUserId && row.user_id !== currentUserId) {
                if (!balances[row.user_id]) balances[row.user_id] = { name: row.borrower_name, amount: 0 };
                balances[row.user_id].amount += row.amount_owed;
            }
            if (row.user_id === currentUserId && row.payer_id !== currentUserId) {
                if (!balances[row.payer_id]) balances[row.payer_id] = { name: row.payer_name, amount: 0 };
                balances[row.payer_id].amount -= row.amount_owed;
            }
        });

        settlements.forEach(s => {
            if (s.payee_id === currentUserId && balances[s.payer_id]) balances[s.payer_id].amount -= s.amount;
            if (s.payer_id === currentUserId && balances[s.payee_id]) balances[s.payee_id].amount += s.amount;
        });

        let totalOwedToYou = 0;
        let totalYouOwe = 0;

        const balanceSummary = Object.values(balances).map(b => {
            if (b.amount > 0)  { totalOwedToYou += b.amount;        return `${b.name} owes you ₹${b.amount.toFixed(2)}`; }
            if (b.amount < 0)  { totalYouOwe += Math.abs(b.amount); return `You owe ${b.name} ₹${Math.abs(b.amount).toFixed(2)}`; }
            return `${b.name}: all settled`;
        }).join('\n') || 'No balances yet';

        const recentSummary = activity.map(e =>
            `- ${e.description} ₹${Number(e.amount).toFixed(2)} on ${e.date} (paid by ${e.payer_name}, category: ${e.category || 'Other'})`
        ).join('\n') || 'No recent expenses';

        const systemMessage = `You are Kinship AI, a friendly financial assistant inside a roommate expense splitting app called Kinship.

You have access to the user's real expense data. Use it to give specific, helpful, and accurate answers.

User's real financial data:
- Total owed to user: ₹${totalOwedToYou.toFixed(2)}
- Total user owes others: ₹${totalYouOwe.toFixed(2)}
- Per-person balances:
${balanceSummary}
- Recent expenses:
${recentSummary}

Rules: Be concise and warm. Use ₹ for amounts. Answer in 2-5 sentences. Never make up numbers. Only use the data provided above. Give practical roommate-specific advice when asked for tips.`;

        const requestBody = JSON.stringify({
            model: 'google/gemma-4-31b-it:free',
            max_tokens: 300,
            messages: [
                { role: 'system', content: systemMessage },
                { role: 'user',   content: message.trim() }
            ]
        });

        const apiKey = process.env.OPENROUTER_API_KEY;
        console.log("API KEY FOUND:", !!process.env.OPENROUTER_API_KEY);
        const reply = await new Promise((resolve, reject) => {
            const options = {
                hostname: 'openrouter.ai',
                path: '/api/v1/chat/completions',
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Authorization': `Bearer ${apiKey}`,
                    'HTTP-Referer': 'http://localhost:3000',
                    'X-Title': 'Kinship App',
                    'Content-Length': Buffer.byteLength(requestBody)
                }
            };

            const request = https.request(options, (response) => {
                let data = '';
                response.on('data', chunk => { data += chunk; });
                response.on('end', () => {
                console.log("OPENROUTER RESPONSE:");
                console.log(data);

                    try {
                        const parsed = JSON.parse(data);
                        if (parsed.error) {
                            reject(new Error(parsed.error.message || 'OpenRouter error'));
                            return;
                        }
                        const text = parsed?.choices?.[0]?.message?.content
                            || "Sorry, I couldn't generate a response.";
                        resolve(text);
                    } catch (e) {
                        reject(new Error('Failed to parse response'));
                    }
                });
            });

            request.on('error', (e) => reject(e));
            request.write(requestBody);
            request.end();
        });

        res.json({ reply });

    } catch (error) {
        console.error('AI chat error:', error.message);
        res.status(500).json({ error: 'AI service unavailable: ' + error.message });
    }
});
/* ---------------- START SERVER ---------------- */

app.listen(PORT, () => {
    console.log(`Kinship server running on http://localhost:${PORT}`);
});
