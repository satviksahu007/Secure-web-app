const express = require('express');
const session = require('express-session');
const bcrypt = require('bcrypt');
const sqlite3 = require('sqlite3').verbose();
const { body, validationResult } = require('express-validator');
const csrf = require('csurf');
const helmet = require('helmet');
const path = require('path');

const app = express();

// Security headers
app.use(helmet());

// Parse form data
app.use(express.urlencoded({ extended: true }));

// Static files
app.use(express.static(path.join(__dirname, 'public')));

// Session setup
app.use(session({
    secret: 'supersecretkey123',
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        secure: false, // change to true if using HTTPS
        sameSite: 'strict'
    }
}));

// CSRF protection
const csrfProtection = csrf();
app.use(csrfProtection);

// Set EJS as template engine
app.set('view engine', 'ejs');

// Database setup
const db = new sqlite3.Database('./database.db');
db.run(`CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL
)`);

// ------------------- ROUTES -------------------

// Signup page
app.get('/signup', (req, res) => {
    res.render('signup', { csrfToken: req.csrfToken(), errors: [] });
});

// Signup POST
app.post('/signup',
    body('username')
        .isAlphanumeric().withMessage('Username must be alphanumeric')
        .isLength({ min: 3 }).withMessage('Username must be at least 3 characters long'),
    body('password')
        .isLength({ min: 6 }).withMessage('Password must be at least 6 characters long'),
    async (req, res) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            return res.render('signup', { csrfToken: req.csrfToken(), errors: errors.array() });
        }

        const { username, password } = req.body;
        const hash = await bcrypt.hash(password, 10);

        db.run("INSERT INTO users(username, password_hash) VALUES (?, ?)", [username, hash], (err) => {
            if (err) return res.send("Username exists or DB error.");
            res.redirect('/login');
        });
    }
);

// Login page
app.get('/login', (req, res) => {
    res.render('login', { csrfToken: req.csrfToken(), errors: [] });
});

// Login POST
app.post('/login',
    body('username').isAlphanumeric(),
    async (req, res) => {
        const { username, password } = req.body;

        db.get("SELECT * FROM users WHERE username = ?", [username], async (err, user) => {
            if (err || !user) return res.send("Invalid credentials");

            const match = await bcrypt.compare(password, user.password_hash);
            if (!match) return res.send("Invalid credentials");

            req.session.userId = user.id;
            res.send("Successfully logged in!");
        });
    }
);

// Start server
app.listen(3000, () => console.log("Server running at http://localhost:3000"));
