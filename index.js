require("dotenv").config();

const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const authRoutes = require("./routes/auth");

const app = express();
const PORT = process.env.PORT || 3001;

if (!process.env.JWT_SECRET) {
    throw new Error("JWT_SECRET is missing");
}

app.use(cors());
app.use(express.json());

// Authentication routes
app.use("/api/auth", authRoutes);

// Test backend
app.get("/", (req, res) => {
    res.send("Authentication backend is running!");
});

// Test authentication routes
app.get("/api/auth/test", (req, res) => {
    res.json({
        message: "Authentication routes are connected!"
    });
});

// Protected route
app.get("/api/auth/protected", (req, res) => {
    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith("Bearer ")) {
        return res.status(401).json({
            message: "Access denied. No token provided."
        });
    }

    try {
        const token = authHeader.split(" ")[1];

        const decoded = jwt.verify(
            token,
            process.env.JWT_SECRET,
            { algorithms: ["HS256"] }
        );

        return res.json({
            message: "Authentication successful!",
            userId: decoded.userId
        });

    } catch (error) {
        return res.status(401).json({
            message: "Invalid or expired token"
        });
    }
});

// Connect to MongoDB
mongoose.connect(process.env.MONGO_DB_URL)
    .then(() => {
        console.log("Connected to MongoDB");

        app.listen(PORT, () => {
            console.log(`Server running on port ${PORT}`);
            console.log("Authentication routes loaded");
        });
    })
    .catch((error) => {
        console.error("MongoDB connection error:", error);
    });