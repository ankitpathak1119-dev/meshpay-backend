"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
const express_1 = __importDefault(require("express"));
const cors_1 = __importDefault(require("cors"));
const crypto_1 = require("./crypto");
const app = (0, express_1.default)();
app.use((0, cors_1.default)());
app.use(express_1.default.json());
// In-memory "Bank" database simulation
const simulatedDB = {
    users: {
        'user_123': {
            balance: 10000,
            linkedBank: 'HDFC Bank',
            upiPinHash: 'hashed_pin_123'
        }
    }
};
// Generate Bank's Root Key Pair on startup
const bankKeyPair = (0, crypto_1.generateKeys)();
app.get('/health', (req, res) => {
    res.json({ status: 'Simulated Bank Backend is running' });
});
// Endpoint to simulate fetching linked bank accounts
app.post('/api/bank/fetch', (req, res) => {
    const { mobileNumber } = req.body;
    // Dummy logic
    if (mobileNumber === '9999999999') {
        res.json({ success: true, accounts: [{ bank: 'HDFC Bank', accNo: '****1234' }] });
    }
    else {
        res.status(404).json({ success: false, message: 'No accounts found' });
    }
});
// Endpoint to issue Offline Tokens
app.post('/api/tokens/issue', (req, res) => {
    const { userId, amount, upiPin } = req.body;
    const user = simulatedDB.users[userId];
    if (!user) {
        return res.status(404).json({ success: false, message: 'User not found' });
    }
    if (user.balance < amount) {
        return res.status(400).json({ success: false, message: 'Insufficient balance' });
    }
    // Dummy PIN check
    if (upiPin !== '1234') {
        return res.status(401).json({ success: false, message: 'Invalid UPI PIN' });
    }
    // Deduct balance
    user.balance -= amount;
    // Issue tokens (e.g., in denominations of 10, 50, 100)
    // For simplicity, issuing 1 token of the requested amount here
    const token = (0, crypto_1.issueToken)(amount, bankKeyPair.privateKey);
    res.json({
        success: true,
        message: 'Tokens issued successfully',
        tokens: [token],
        remainingBalance: user.balance
    });
});
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`Simulated Bank Backend listening on port ${PORT}`);
});
