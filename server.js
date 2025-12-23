const express = require('express');
const bodyParser = require('body-parser');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const fs = require('fs');
const path = require('path');

const app = express();
app.use(express.static('public'));
const PORT = 3000;
const SECRET_KEY = 'your-secret-key-change-this-in-production';
const ADMIN_SECRET_KEY = 'admin-secret-key-change-this';

// Middleware
app.use(cors());
app.use(bodyParser.json());
app.use(express.static('public'));

// Database files
const DB_FILE = path.join(__dirname, 'users.json');
const ORDERS_FILE = path.join(__dirname, 'orders.json');

// Initialize database files if they don't exist
if (!fs.existsSync(DB_FILE)) {
    fs.writeFileSync(DB_FILE, JSON.stringify({ users: [] }));
}

if (!fs.existsSync(ORDERS_FILE)) {
    fs.writeFileSync(ORDERS_FILE, JSON.stringify({ orders: [] }));
}

// Helper functions
function readDB() {
    const data = fs.readFileSync(DB_FILE, 'utf8');
    return JSON.parse(data);
}

function writeDB(data) {
    fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2));
}

function readOrders() {
    const data = fs.readFileSync(ORDERS_FILE, 'utf8');
    return JSON.parse(data);
}

function writeOrders(data) {
    fs.writeFileSync(ORDERS_FILE, JSON.stringify(data, null, 2));
}

// Middleware to verify user token
function verifyToken(req, res, next) {
    try {
        const token = req.headers.authorization?.split(' ')[1];
        
        if (!token) {
            return res.status(401).json({ error: 'No token provided' });
        }

        const decoded = jwt.verify(token, SECRET_KEY);
        req.userId = decoded.id;
        next();
    } catch (error) {
        res.status(401).json({ error: 'Invalid token' });
    }
}

// Middleware to verify admin token
function verifyAdminToken(req, res, next) {
    try {
        const token = req.headers.authorization?.split(' ')[1];
        
        if (!token) {
            return res.status(401).json({ error: 'No token provided' });
        }

        const decoded = jwt.verify(token, ADMIN_SECRET_KEY);
        if (!decoded.isAdmin) {
            return res.status(403).json({ error: 'Access denied' });
        }
        next();
    } catch (error) {
        res.status(401).json({ error: 'Invalid admin token' });
    }
}

// ===== USER ROUTES =====

// Signup
app.post('/api/signup', async (req, res) => {
    try {
        const { name, email, password, city, address } = req.body;

        if (!name || !email || !password || !city || !address) {
            return res.status(400).json({ error: 'All fields are required' });
        }

        const db = readDB();

        if (db.users.find(u => u.email === email)) {
            return res.status(400).json({ error: 'Email already registered' });
        }

        const hashedPassword = await bcrypt.hash(password, 10);

        const newUser = {
            id: Date.now().toString(),
            name,
            email,
            password: hashedPassword,
            city,
            address,
            createdAt: new Date().toISOString()
        };

        db.users.push(newUser);
        writeDB(db);

        const token = jwt.sign({ id: newUser.id, email: newUser.email }, SECRET_KEY, { expiresIn: '7d' });

        res.json({
            success: true,
            token,
            user: {
                id: newUser.id,
                name: newUser.name,
                email: newUser.email,
                city: newUser.city,
                address: newUser.address
            }
        });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Server error' });
    }
});

// Login
app.post('/api/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        if (!email || !password) {
            return res.status(400).json({ error: 'All fields are required' });
        }

        const db = readDB();
        const user = db.users.find(u => u.email === email);

        if (!user) {
            return res.status(400).json({ error: 'Invalid email or password' });
        }

        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) {
            return res.status(400).json({ error: 'Invalid email or password' });
        }

        const token = jwt.sign({ id: user.id, email: user.email }, SECRET_KEY, { expiresIn: '7d' });

        res.json({
            success: true,
            token,
            user: {
                id: user.id,
                name: user.name,
                email: user.email,
                city: user.city,
                address: user.address
            }
        });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Server error' });
    }
});

// Verify token
app.get('/api/verify', (req, res) => {
    try {
        const token = req.headers.authorization?.split(' ')[1];
        
        if (!token) {
            return res.status(401).json({ error: 'No token provided' });
        }

        const decoded = jwt.verify(token, SECRET_KEY);
        const db = readDB();
        const user = db.users.find(u => u.id === decoded.id);

        if (!user) {
            return res.status(401).json({ error: 'User not found' });
        }

        res.json({
            success: true,
            user: {
                id: user.id,
                name: user.name,
                email: user.email,
                city: user.city,
                address: user.address
            }
        });
    } catch (error) {
        res.status(401).json({ error: 'Invalid token' });
    }
});

// ===== ORDER ROUTES =====

// Save order (when user clicks Buy Now)
app.post('/api/orders', verifyToken, (req, res) => {
    try {
        const { items, totalPrice } = req.body;
        
        if (!items || items.length === 0) {
            return res.status(400).json({ error: 'Cart is empty' });
        }

        const db = readDB();
        const user = db.users.find(u => u.id === req.userId);

        if (!user) {
            return res.status(404).json({ error: 'User not found' });
        }

        const ordersDB = readOrders();
        
        const newOrder = {
            id: Date.now().toString(),
            userId: user.id,
            userName: user.name,
            userEmail: user.email,
            userCity: user.city,
            userAddress: user.address,
            items: items,
            totalPrice: totalPrice,
            status: 'pending', // pending, completed, cancelled
            createdAt: new Date().toISOString()
        };

        ordersDB.orders.push(newOrder);
        writeOrders(ordersDB);

        res.json({
            success: true,
            order: newOrder
        });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Server error' });
    }
});

// Get user's orders
app.get('/api/orders/my-orders', verifyToken, (req, res) => {
    try {
        const ordersDB = readOrders();
        const userOrders = ordersDB.orders.filter(order => order.userId === req.userId);
        
        res.json({
            success: true,
            orders: userOrders
        });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Server error' });
    }
});

// ===== ADMIN ROUTES =====

// Admin login
app.post('/api/admin/login', async (req, res) => {
    try {
        const { username, password } = req.body;

        // Hardcoded admin credentials (you can modify these)
        const ADMIN_USERNAME = 'admin';
        const ADMIN_PASSWORD = 'admin123'; // Change this in production!

        if (username !== ADMIN_USERNAME || password !== ADMIN_PASSWORD) {
            return res.status(401).json({ error: 'Invalid admin credentials' });
        }

        const token = jwt.sign(
            { username: ADMIN_USERNAME, isAdmin: true }, 
            ADMIN_SECRET_KEY, 
            { expiresIn: '24h' }
        );

        res.json({
            success: true,
            token,
            admin: { username: ADMIN_USERNAME }
        });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Server error' });
    }
});

// Get all users (admin only)
app.get('/api/admin/users', verifyAdminToken, (req, res) => {
    try {
        const db = readDB();
        
        // Remove passwords from response
        const users = db.users.map(user => ({
            id: user.id,
            name: user.name,
            email: user.email,
            city: user.city,
            address: user.address,
            createdAt: user.createdAt
        }));

        res.json({
            success: true,
            users: users
        });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Server error' });
    }
});

// Get all orders (admin only)
app.get('/api/admin/orders', verifyAdminToken, (req, res) => {
    try {
        const ordersDB = readOrders();
        
        res.json({
            success: true,
            orders: ordersDB.orders
        });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Server error' });
    }
});

// Update order status (admin only)
app.patch('/api/admin/orders/:orderId', verifyAdminToken, (req, res) => {
    try {
        const { orderId } = req.params;
        const { status } = req.body;

        if (!['pending', 'completed', 'cancelled'].includes(status)) {
            return res.status(400).json({ error: 'Invalid status' });
        }

        const ordersDB = readOrders();
        const orderIndex = ordersDB.orders.findIndex(o => o.id === orderId);

        if (orderIndex === -1) {
            return res.status(404).json({ error: 'Order not found' });
        }

        ordersDB.orders[orderIndex].status = status;
        ordersDB.orders[orderIndex].updatedAt = new Date().toISOString();
        
        writeOrders(ordersDB);

        res.json({
            success: true,
            order: ordersDB.orders[orderIndex]
        });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Server error' });
    }
});

// Get dashboard statistics (admin only)
app.get('/api/admin/stats', verifyAdminToken, (req, res) => {
    try {
        const db = readDB();
        const ordersDB = readOrders();

        const stats = {
            totalUsers: db.users.length,
            totalOrders: ordersDB.orders.length,
            pendingOrders: ordersDB.orders.filter(o => o.status === 'pending').length,
            completedOrders: ordersDB.orders.filter(o => o.status === 'completed').length,
            totalRevenue: ordersDB.orders
                .filter(o => o.status === 'completed')
                .reduce((sum, order) => sum + parseFloat(order.totalPrice.replace(/[^0-9.-]+/g, '')), 0)
        };

        res.json({
            success: true,
            stats: stats
        });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Server error' });
    }
});

// Start server
app.listen(PORT, () => {
    console.log(`Server running on http://localhost:${PORT}`);
    console.log(`Admin credentials: username='admin', password='admin123'`);
});