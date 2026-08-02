import express, { Request, Response } from 'express';
import cors from 'cors';
import { PrismaClient } from '@prisma/client';
import { generateKeys, issueToken } from './crypto';
import { syncTransactions } from './sync';

const app = express();
export const prisma = new PrismaClient();

app.use(cors());
app.use(express.json());

// Generate Bank's Root Key Pair on startup
const bankKeyPair = generateKeys();

app.get('/health', (req: Request, res: Response) => {
    res.json({ status: 'Real Bank Backend is running' });
});

// Endpoint to simulate fetching linked bank accounts & registering user
app.post('/api/bank/fetch', async (req: Request, res: Response) => {
    const { mobileNumber } = req.body;
    
    // In real app, we'd verify OTP here.
    try {
        let user = await prisma.user.findUnique({ where: { mobileNumber } });
        if (!user) {
            // Register a dummy user if not exists
            user = await prisma.user.create({
                data: {
                    mobileNumber,
                    upiPinHash: '1234', // dummy pin
                    linkedBank: 'HDFC Bank',
                    balance: 10000
                }
            });
        }
        res.json({ success: true, accounts: [{ bank: user.linkedBank, accNo: '****1234' }], userId: user.id });
    } catch (e) {
        res.status(500).json({ success: false, message: 'DB Error' });
    }
});

// Endpoint to issue Offline Tokens
app.post('/api/tokens/issue', async (req: Request, res: Response) => {
    const { userId, amount, upiPin } = req.body;

    try {
        let user = await prisma.user.findUnique({ where: { id: userId } });
        if (!user) {
            // For prototype testing: Create the dummy user automatically if they don't exist
            user = await prisma.user.create({
                data: {
                    id: userId,
                    mobileNumber: '9999999999',
                    upiPinHash: '1234',
                    linkedBank: 'HDFC Bank',
                    balance: 10000
                }
            });
        }

        if (user.balance < amount) {
            return res.status(400).json({ success: false, message: 'Insufficient balance' });
        }

        // Dummy PIN check
        if (upiPin !== user.upiPinHash) {
            return res.status(401).json({ success: false, message: 'Invalid UPI PIN' });
        }

        // Issue tokens
        const token = issueToken(amount, bankKeyPair.privateKey);

        // Deduct balance securely
        const updatedUser = await prisma.user.update({
            where: { id: userId },
            data: { balance: { decrement: amount } }
        });

        res.json({
            success: true,
            message: 'Tokens issued successfully',
            tokens: [token],
            remainingBalance: updatedUser.balance
        });
    } catch(e: any) {
        console.error("Token Issue Error:", e);
        res.status(500).json({ success: false, message: 'DB Error: ' + e.message });
    }
});

// Endpoint to sync offline transactions
app.post('/api/sync', syncTransactions);

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`Real Bank Backend listening on port ${PORT}`);
});
