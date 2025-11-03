// Load environment variables from .env file
require('dotenv').config();

const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');

const app = express();

// --- Middleware ---
app.use(cors());
app.use(express.json());

// --- Database Connection ---
const MONGO_URI = process.env.MONGO_URI;
const JWT_SECRET = process.env.JWT_SECRET;

if (!MONGO_URI) {
    console.error("FATAL ERROR: MONGO_URI is not defined in .env file");
    process.exit(1);
}
if (!JWT_SECRET) {
    console.error("FATAL ERROR: JWT_SECRET is not defined in .env file");
    process.exit(1);
}

mongoose.connect(MONGO_URI)
    .then(() => console.log("MongoDB Connected"))
    .catch(err => {
        console.error("MongoDB Connection Error:", err);
        process.exit(1);
    });

// --- User Schema and Model ---
const UserSchema = new mongoose.Schema({
    fullName: {
        type: String,
        required: true
    },
    email: {
        type: String,
        required: true,
        unique: true, // Ensures no two users have the same email
        lowercase: true,
        index: true // Creates an index for faster email lookups
    },
    username: {
        type: String,
        required: true,
        unique: true, // Ensures no two users have the same username
        lowercase: true,
        index: true // Creates an index for faster username lookups
    },
    password: {
        type: String,
        required: true
    },
    createdAt: {
        type: Date,
        default: Date.now
    }
});

// --- Password Hashing Middleware ---
UserSchema.pre('save', async function (next) {
    // Only hash the password if it's new or has been modified
    if (!this.isModified('password')) {
        return next();
    }
    
    try {
        // Generate a 'salt' - random characters to add to the hash
        const salt = await bcrypt.genSalt(10);
        // Hash the password with the salt
        this.password = await bcrypt.hash(this.password, salt);
        next();
    } catch (error) {
        next(error);
    }
});

const User = mongoose.model('User', UserSchema);

// --- [NEW] Expense Schema and Model ---
// This defines the structure for the 'expenses' collection
const ExpenseSchema = new mongoose.Schema({
    user: {
        type: mongoose.Schema.Types.ObjectId, // Links to a User
        ref: 'User', // References the 'User' model
        required: true
    },
    date: {
        type: Date,
        required: true
    },
    description: {
        type: String,
        required: true,
        trim: true // Removes whitespace
    },
    amount: {
        type: Number,
        required: true,
        min: 0.01 // Must be a positive number
    },
    category: {
        type: String,
        default: 'General'
    },
    createdAt: {
        type: Date,
        default: Date.now
    }
});

const Expense = mongoose.model('Expense', ExpenseSchema);

// --- [NEW] Authentication Middleware ---
// This function will verify the JWT and protect routes
const authMiddleware = (req, res, next) => {
    // Get token from the 'Authorization' header
    const authHeader = req.headers['authorization'];
    // The header is typically "Bearer TOKEN"
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
        return res.status(401).json({ message: "Access denied. No token provided." });
    }

    try {
        // Verify the token
        const decoded = jwt.verify(token, JWT_SECRET);
        // Add the user's payload (which includes their ID) to the request
        req.user = decoded.user;
        next(); // Proceed to the protected route
    } catch (error) {
        res.status(400).json({ message: "Invalid token." });
    }
};


// --- API Routes ---

// [POST] /api/register
app.post('/api/register', async (req, res) => {
    try {
        const { fullName, email, username, password } = req.body;

        // Simple validation
        if (!fullName || !email || !username || !password) {
            return res.status(400).json({ message: "Please fill in all fields." });
        }

        // Check if user already exists (by email or username)
        let userExists = await User.findOne({ $or: [{ email }, { username }] });
        if (userExists) {
            return res.status(400).json({ message: "Email or username already in use." });
        }

        // Create new user instance
        const newUser = new User({
            fullName,
            email,
            username,
            password // The password will be hashed by the 'pre-save' hook
        });

        // Save user to the database
        await newUser.save();

        res.status(201).json({ message: "User registered successfully!" });

    } catch (error) {
        console.error("Registration Error:", error);
        res.status(500).json({ message: "Server error during registration." });
    }
});

// [POST] /api/login
app.post('/api/login', async (req, res) => {
    try {
        const { usernameOrEmail, password } = req.body;

        // Find user by either their username or email
        const user = await User.findOne({
            $or: [{ email: usernameOrEmail }, { username: usernameOrEmail }]
        });

        // Check if user exists
        if (!user) {
            return res.status(400).json({ message: "Invalid username or email." });
        }

        // Check if password is correct
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) {
            return res.status(400).json({ message: "Invalid password." });
        }

        // If credentials are correct, create a JSON Web Token (JWT)
        const payload = {
            user: {
                id: user.id,
                username: user.username
            }
        };

        // Sign the token with the secret key
        jwt.sign(
            payload,
            JWT_SECRET,
            { expiresIn: '1h' }, // Token expires in 1 hour
            (err, token) => {
                if (err) throw err;
                // Send the token and user's full name back to the client
                res.json({
                    message: "Login successful!",
                    token: token,
                    user: {
                        fullName: user.fullName,
                        username: user.username
                    }
                });
            }
        );

    } catch (error) {
        console.error("Login Error:", error);
        res.status(500).json({ message: "Server error during login." });
    }
});

// --- [NEW] Expense API Routes ---

// [GET] /api/expenses
// Gets all expenses for the logged-in user
// This is a *protected* route
app.get('/api/expenses', authMiddleware, async (req, res) => {
    try {
        // Find expenses belonging to the user ID from the token
        // We sort by date descending (-1) to show newest first
        const expenses = await Expense.find({ user: req.user.id }).sort({ date: -1 });
        res.json(expenses);
    } catch (error) {
        console.error("Error fetching expenses:", error);
        res.status(500).json({ message: "Server error fetching expenses." });
    }
});

// [POST] /api/expenses
// Adds a new expense for the logged-in user
// This is a *protected* route
app.post('/api/expenses', authMiddleware, async (req, res) => {
    try {
        const { date, description, amount, category } = req.body;

        // Basic validation
        if (!date || !description || !amount) {
            return res.status(400).json({ message: "Please provide date, description, and amount." });
        }

        const newExpense = new Expense({
            user: req.user.id, // Set the user from the token
            date,
            description,
            amount,
            category
        });

        await newExpense.save();
        res.status(201).json(newExpense); // Return the newly created expense

    } catch (error) {
        console.error("Error adding expense:", error);
        res.status(500).json({ message: "Server error adding expense." });
    }
});

// [DELETE] /api/expenses/:id
// Deletes a specific expense for the logged-in user
// This is a *protected* route
app.delete('/api/expenses/:id', authMiddleware, async (req, res) => {
    try {
        const expense = await Expense.findById(req.params.id);

        if (!expense) {
            return res.status(404).json({ message: "Expense not found." });
        }

        // Security check: Make sure the user owns this expense
        if (expense.user.toString() !== req.user.id) {
            return res.status(401).json({ message: "Not authorized to delete this expense." });
        }

        await expense.deleteOne(); // Use deleteOne() on the document

        res.json({ message: "Expense deleted successfully." });

    } catch (error) {
        console.error("Error deleting expense:", error);
        res.status(500).json({ message: "Server error deleting expense." });
    }
});


// --- Start the Server ---
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));

