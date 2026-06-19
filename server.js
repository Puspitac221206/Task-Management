const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
app.use(express.json());

const JWT_SECRET = 'fieldworksecretkey123';

// 🗄️ 1. DATABASE CONNECTIVITY AUTOMATIC INITIALIZATION
const db = new sqlite3.Database('./taskmanager.db', (err) => {
    if (err) console.error("Database connection failed:", err.message);
    else console.log("SQLite Database Connected Successfully!");
});

// Create tables inline to ensure database is structural
db.serialize(() => {
    db.run(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        role TEXT DEFAULT 'user'
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS tasks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        description TEXT,
        status TEXT DEFAULT 'Pending',
        assigned_to INTEGER,
        due_date TEXT,
        FOREIGN KEY(assigned_to) REFERENCES users(id)
    )`);
});

// 🔒 2. ROLE INTERCEPTION MIDDLEWARES
const verifyToken = (req, res, next) => {
    const token = req.headers['authorization']?.split(' ')[1];
    if (!token) return res.status(401).json({ error: "Token missing, access denied" });

    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        req.user = decoded;
        next();
    } catch (err) {
        return res.status(401).json({ error: "Invalid Token" });
    }
};

const isAdmin = (req, res, next) => {
    if (req.user && req.user.role === 'admin') {
        next();
    } else {
        return res.status(403).json({ error: "Access denied. Admins only!" });
    }
};

// 🔑 3. AUTHENTICATION ROUTING ENDPOINTS
app.post('/api/auth/register', async (req, res) => {
    const { name, email, password, role } = req.body;
    if (!name || !email || !password) return res.status(400).json({ error: "Missing required fields" });

    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        const userRole = role || 'user';

        db.run(`INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)`, 
        [name, email, hashedPassword, userRole], function(err) {
            if (err) return res.status(400).json({ error: "Email already exists or DB error" });
            res.status(201).json({ message: "Account created successfully!", userId: this.lastID, role: userRole });
        });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

app.post('/api/auth/login', (req, res) => {
    const { email, password } = req.body;

    db.get(`SELECT * FROM users WHERE email = ?`, [email], async (err, user) => {
        if (err || !user) return res.status(400).json({ error: "Invalid credentials" });

        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) return res.status(400).json({ error: "Invalid credentials" });

        const token = jwt.sign({ id: user.id, role: user.role }, JWT_SECRET, { expiresIn: '24h' });
        res.json({ message: "Login successful", token, role: user.role });
    });
});

// 📋 4. FIELD WORK TASK CRUD LOGICS
// Create Task (Admin Only)
app.post('/api/tasks', verifyToken, isAdmin, (req, res) => {
    const { title, description, assigned_to, due_date } = req.body;
    db.run(`INSERT INTO tasks (title, description, assigned_to, due_date) VALUES (?, ?, ?, ?)`,
    [title, description, assigned_to, due_date], function(err) {
        if (err) return res.status(400).json({ error: err.message });
        res.status(201).json({ message: "Task assigned successfully", taskId: this.lastID });
    });
});

// View All Tasks (Admin Only)
app.get('/api/tasks', verifyToken, isAdmin, (req, res) => {
    db.all(`SELECT * FROM tasks`, [], (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows);
    });
});

// View My Assigned Tasks (Worker Interface)
app.get('/api/tasks/my-tasks', verifyToken, (req, res) => {
    db.all(`SELECT * FROM tasks WHERE assigned_to = ?`, [req.user.id], (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows);
    });
});

// Update Task Status (Worker can update his own task)
app.put('/api/tasks/:id', verifyToken, (req, res) => {
    const { status } = req.body;
    const taskId = req.params.id;

    db.get(`SELECT assigned_to FROM tasks WHERE id = ?`, [taskId], (err, row) => {
        if (!row) return res.status(404).json({ error: "Task not found" });

        if (req.user.role !== 'admin' && row.assigned_to !== req.user.id) {
            return res.status(403).json({ error: "Access denied. This task is not assigned to you!" });
        }

        db.run(`UPDATE tasks SET status = ? WHERE id = ?`, [status, taskId], function(err) {
            if (err) return res.status(400).json({ error: err.message });
            res.json({ message: "Task status updated successfully" });
        });
    });
});

// 🚀 RUN TIME EXECUTOR
const PORT = 5001;
app.listen(PORT, () => {
    console.log(`Server started on port ${PORT}`);
});