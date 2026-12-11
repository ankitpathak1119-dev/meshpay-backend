import express, { Request, Response } from 'express';
import cors from 'cors';
import { PrismaClient } from '@prisma/client';
import { hashPin, issueTokenBundle, loadOrCreateBankKeys, verifyPin } from './crypto';
import { syncTransactions } from './sync';

const app = express();
export const prisma = new PrismaClient();

app.use(cors());
app.use(express.json());

// Load persistent Bank Root Key Pair (or dev fallback)
export const bankKeyPair = loadOrCreateBankKeys();

app.get('/health', (_req: Request, res: Response) => {
    res.json({ status: 'Real Bank Backend is running' });
});

// Expose Bank's public key so Android devices can pin/cache it for offline verification
app.get('/api/keys/public', (_req: Request, res: Response) => {
    res.json({ success: true, publicKey: bankKeyPair.publicKey });
});

// Endpoint to fetch linked bank accounts & register user
app.post('/api/bank/fetch', async (req: Request, res: Response) => {
    const { mobileNumber, upiPin } = req.body;

    if (!mobileNumber || typeof mobileNumber !== 'string') {
        return res.status(400).json({ success: false, message: 'mobileNumber is required' });
    }

    try {
        let user = await prisma.user.findUnique({ where: { mobileNumber } });
        if (!user) {
            const initialPin = typeof upiPin === 'string' && upiPin.length >= 4 ? upiPin : '1234';
            user = await prisma.user.create({
                data: {
                    mobileNumber,
                    upiPinHash: hashPin(initialPin),
                    linkedBank: 'HDFC Bank',
                    balance: 10000
                }
            });
        }
        res.json({
            success: true,
            accounts: [{ bank: user.linkedBank, accNo: '****1234' }],
            userId: user.id,
            balance: user.balance
        });
    } catch (e: any) {
        console.error('Bank Fetch Error:', e);
        res.status(500).json({ success: false, message: 'DB Error' });
    }
});

// Endpoint to issue multi-denomination Offline Tokens
app.post('/api/tokens/issue', async (req: Request, res: Response) => {
    const { userId, amount, upiPin } = req.body;

    if (!userId || !Number.isInteger(amount) || amount <= 0 || amount > 10000) {
        return res.status(400).json({ success: false, message: 'Valid userId and integer amount (1-10000) required' });
    }
    if (!upiPin || typeof upiPin !== 'string') {
        return res.status(400).json({ success: false, message: 'upiPin is required' });
    }

    try {
        let user = await prisma.user.findUnique({ where: { id: userId } });
        if (!user) {
            // Auto-provision prototype test user with unique placeholder mobileNumber
            user = await prisma.user.create({
                data: {
                    id: userId,
                    mobileNumber: `auto_${userId}`,
                    upiPinHash: hashPin('1234'),
                    linkedBank: 'HDFC Bank',
                    balance: 10000
                }
            });
        }

        if (!verifyPin(upiPin, user.upiPinHash)) {
            return res.status(401).json({ success: false, message: 'Invalid UPI PIN' });
        }

        // Atomic balance check + decrement prevents concurrent over-withdrawal
        const updated = await prisma.user.updateMany({
            where: { id: userId, balance: { gte: amount } },
            data: { balance: { decrement: amount } }
        });

        if (updated.count === 0) {
            return res.status(400).json({ success: false, message: 'Insufficient balance' });
        }

        const refreshedUser = await prisma.user.findUnique({ where: { id: userId } });
        const tokens = issueTokenBundle(amount, bankKeyPair.privateKey);

        res.json({
            success: true,
            message: 'Tokens issued successfully',
            tokens,
            remainingBalance: refreshedUser?.balance ?? (user.balance - amount),
            publicKey: bankKeyPair.publicKey
        });
    } catch (e: any) {
        console.error('Token Issue Error:', e);
        res.status(500).json({ success: false, message: 'DB Error: ' + e.message });
    }
});

// Endpoint to sync offline transactions
app.post('/api/sync', (req: Request, res: Response) => syncTransactions(req, res, bankKeyPair.publicKey));

const PORT = process.env.PORT || 3000;
if (require.main === module) {
    app.listen(PORT, () => {
        console.log(`Real Bank Backend listening on port ${PORT}`);
    });
}

export { app };
