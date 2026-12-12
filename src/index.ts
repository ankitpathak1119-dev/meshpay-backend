import crypto from 'crypto';
import express, { Request, Response } from 'express';
import cors from 'cors';
import { PrismaClient } from '@prisma/client';
import { AuthRequest, loginHandler, requireAuth } from './auth';
import { issueTokenBundle, loadOrCreateBankKeys, verifyPin } from './crypto';
import { creditUpiDeposit, lockOfflineFunds, withdrawToUpi } from './ledgerService';
import { syncTransactions } from './sync';
import { isValidUpiVpa, upiProvider } from './upiProvider';

const app = express();
export const prisma = new PrismaClient();

app.use(cors());
app.use(express.json());

export const bankKeyPair = loadOrCreateBankKeys();

app.get('/health', (_req: Request, res: Response) => {
    res.json({ status: 'Real Bank Backend is running', mode: 'UPI_SANDBOX' });
});

app.get('/api/keys/public', (_req: Request, res: Response) => {
    res.json({ success: true, publicKey: bankKeyPair.publicKey });
});

// Auth endpoint: OTP/PIN login returning JWT (new users start with ₹0 balance)
app.post('/api/auth/login', loginHandler);

// Authenticated user profile + ledger & payout history
app.get('/api/profile', requireAuth, async (req: AuthRequest, res: Response) => {
    try {
        const user = await prisma.user.findUnique({ where: { id: req.userId } });
        if (!user) {
            return res.status(404).json({ success: false, message: 'User not found' });
        }
        const [ledgerEntries, payoutOrders] = await Promise.all([
            prisma.ledgerEntry.findMany({
                where: { userId: user.id },
                orderBy: { createdAt: 'desc' },
                take: 15
            }),
            prisma.payoutOrder.findMany({
                where: { userId: user.id },
                orderBy: { createdAt: 'desc' },
                take: 10
            })
        ]);
        return res.json({
            success: true,
            userId: user.id,
            mobileNumber: user.mobileNumber,
            balance: user.balance,
            merchantBalance: user.merchantBalance,
            shopName: user.shopName,
            shopTagline: user.shopTagline,
            upiVpa: user.upiVpa,
            isFrozen: user.isFrozen,
            ledgerEntries,
            payoutOrders
        });
    } catch (e: any) {
        console.error('Profile Error:', e);
        return res.status(500).json({ success: false, message: 'Failed to load profile' });
    }
});

// Create a UPI Add Money order
app.post('/api/funding/upi-order', requireAuth, async (req: AuthRequest, res: Response) => {
    const { amount } = req.body as { amount?: number };
    if (!Number.isInteger(amount) || !amount || amount <= 0 || amount > 10000) {
        return res.status(400).json({ success: false, message: 'Integer amount (1-10000) required' });
    }

    try {
        const orderId = crypto.randomUUID();
        const { providerOrderId, upiUri } = upiProvider.createUpiCollectOrder(orderId, amount);
        const order = await prisma.fundingOrder.create({
            data: {
                id: orderId,
                userId: req.userId!,
                amount,
                providerOrderId,
                upiUri,
                status: 'CREATED'
            }
        });
        return res.json({
            success: true,
            orderId: order.id,
            providerOrderId: order.providerOrderId,
            amount: order.amount,
            upiUri: order.upiUri
        });
    } catch (e: any) {
        console.error('Create UPI Order Error:', e);
        return res.status(500).json({ success: false, message: 'Failed to create UPI funding order' });
    }
});

// Sandbox helper that emits and verifies a real HMAC-SHA256 webhook for a CREATED funding order
app.post('/api/funding/sandbox-confirm', requireAuth, async (req: AuthRequest, res: Response) => {
    const { orderId } = req.body as { orderId?: string };
    if (!orderId) {
        return res.status(400).json({ success: false, message: 'orderId is required' });
    }

    try {
        const order = await prisma.fundingOrder.findUnique({ where: { id: orderId } });
        if (!order || order.userId !== req.userId) {
            return res.status(404).json({ success: false, message: 'Funding order not found' });
        }

        const payloadObj = {
            providerOrderId: order.providerOrderId,
            providerPaymentId: `pay_sbx_${crypto.randomUUID().slice(0, 12)}`,
            amount: order.amount
        };
        const rawPayload = JSON.stringify(payloadObj);
        const sig = upiProvider.signWebhookPayload(rawPayload);
        if (!upiProvider.verifyWebhookSignature(rawPayload, sig)) {
            return res.status(401).json({ success: false, message: 'Webhook signature check failed' });
        }

        const result = await creditUpiDeposit(
            payloadObj.providerOrderId,
            payloadObj.providerPaymentId,
            payloadObj.amount
        );
        if (!result.ok) {
            return res.status(400).json({ success: false, message: result.reason || 'Deposit failed' });
        }

        return res.json({
            success: true,
            message: result.alreadyProcessed ? 'Order already credited' : 'UPI payment captured',
            balance: result.balance,
            orderId: order.id,
            status: 'CAPTURED'
        });
    } catch (e: any) {
        console.error('Sandbox Confirm Error:', e);
        return res.status(500).json({ success: false, message: 'Failed to confirm sandbox payment' });
    }
});

// Signed webhook receiver for UPI Gateway callbacks
app.post('/api/webhooks/upi', async (req: Request, res: Response) => {
    const signature = req.headers['x-meshpay-signature'];
    if (typeof signature !== 'string') {
        return res.status(401).json({ success: false, message: 'Missing webhook signature' });
    }
    const rawPayload = JSON.stringify(req.body);
    if (!upiProvider.verifyWebhookSignature(rawPayload, signature)) {
        return res.status(401).json({ success: false, message: 'Invalid webhook signature' });
    }

    const { providerOrderId, providerPaymentId, amount } = req.body as {
        providerOrderId?: string;
        providerPaymentId?: string;
        amount?: number;
    };
    if (!providerOrderId || !providerPaymentId || !Number.isInteger(amount)) {
        return res.status(400).json({ success: false, message: 'Invalid webhook payload' });
    }

    const result = await creditUpiDeposit(providerOrderId, providerPaymentId, amount!);
    if (!result.ok) {
        return res.status(400).json({ success: false, message: result.reason });
    }
    return res.json({ success: true, balance: result.balance });
});

// Issue multi-denomination Offline Tokens from funded Escrow Balance
app.post('/api/tokens/issue', requireAuth, async (req: AuthRequest, res: Response) => {
    const { amount, upiPin } = req.body as { amount?: number; upiPin?: string };
    const userId = req.userId!;

    if (!Number.isInteger(amount) || !amount || amount <= 0 || amount > 5000) {
        return res.status(400).json({ success: false, message: 'Offline withdrawal limit is ₹1 to ₹5000' });
    }
    if (!upiPin || typeof upiPin !== 'string') {
        return res.status(400).json({ success: false, message: 'upiPin is required' });
    }

    try {
        const user = await prisma.user.findUnique({ where: { id: userId } });
        if (!user) {
            return res.status(404).json({ success: false, message: 'User not found' });
        }
        if (!verifyPin(upiPin, user.upiPinHash)) {
            return res.status(401).json({ success: false, message: 'Invalid UPI PIN' });
        }

        const lockResult = await lockOfflineFunds(userId, amount);
        if (!lockResult.ok) {
            return res.status(400).json({ success: false, message: lockResult.reason });
        }

        const tokens = issueTokenBundle(amount, bankKeyPair.privateKey);
        return res.json({
            success: true,
            message: 'Tokens issued successfully',
            tokens,
            remainingBalance: lockResult.remainingBalance,
            publicKey: bankKeyPair.publicKey
        });
    } catch (e: any) {
        console.error('Token Issue Error:', e);
        return res.status(500).json({ success: false, message: 'DB Error: ' + e.message });
    }
});

// Save Merchant storefront customization (Shop Name, Tagline, UPI VPA)
app.post('/api/merchant/profile', requireAuth, async (req: AuthRequest, res: Response) => {
    const { shopName, shopTagline, upiVpa } = req.body as {
        shopName?: string;
        shopTagline?: string;
        upiVpa?: string;
    };

    const cleanShopName = typeof shopName === 'string' ? shopName.trim().slice(0, 40) : '';
    const cleanTagline = typeof shopTagline === 'string' ? shopTagline.trim().slice(0, 50) : '';
    const cleanVpa = typeof upiVpa === 'string' ? upiVpa.trim() : '';

    if (cleanShopName.length < 2) {
        return res.status(400).json({ success: false, message: 'Shop name (min 2 characters) required' });
    }
    if (cleanVpa.length > 0 && !isValidUpiVpa(cleanVpa)) {
        return res.status(400).json({ success: false, message: 'Valid UPI ID required (e.g. shop@ybl)' });
    }

    try {
        const updated = await prisma.user.update({
            where: { id: req.userId! },
            data: {
                shopName: cleanShopName,
                shopTagline: cleanTagline || null,
                ...(cleanVpa.length > 0 ? { upiVpa: cleanVpa } : {})
            }
        });
        return res.json({
            success: true,
            shopName: updated.shopName,
            shopTagline: updated.shopTagline,
            upiVpa: updated.upiVpa
        });
    } catch (e: any) {
        console.error('Merchant Profile Error:', e);
        return res.status(500).json({ success: false, message: 'Failed to save merchant profile' });
    }
});

// Save Merchant's UPI VPA for settlement payouts
app.post('/api/payouts/upi-vpa', requireAuth, async (req: AuthRequest, res: Response) => {
    const { upiVpa } = req.body as { upiVpa?: string };
    if (!upiVpa || !isValidUpiVpa(upiVpa)) {
        return res.status(400).json({ success: false, message: 'Valid UPI ID required (e.g. shop@ybl)' });
    }

    try {
        const updated = await prisma.user.update({
            where: { id: req.userId! },
            data: { upiVpa: upiVpa.trim() }
        });
        return res.json({ success: true, upiVpa: updated.upiVpa });
    } catch (e: any) {
        console.error('Save VPA Error:', e);
        return res.status(500).json({ success: false, message: 'Failed to save UPI ID' });
    }
});

// Withdraw Merchant settled balance to UPI ID
app.post('/api/payouts/upi-withdraw', requireAuth, async (req: AuthRequest, res: Response) => {
    const { amount, upiVpa, upiPin, idempotencyKey } = req.body as {
        amount?: number;
        upiVpa?: string;
        upiPin?: string;
        idempotencyKey?: string;
    };

    if (!Number.isInteger(amount) || !amount || amount <= 0) {
        return res.status(400).json({ success: false, message: 'Valid integer withdrawal amount required' });
    }
    if (!upiPin || typeof upiPin !== 'string') {
        return res.status(400).json({ success: false, message: 'upiPin is required' });
    }

    try {
        const user = await prisma.user.findUnique({ where: { id: req.userId! } });
        if (!user) {
            return res.status(404).json({ success: false, message: 'User not found' });
        }
        if (!verifyPin(upiPin, user.upiPinHash)) {
            return res.status(401).json({ success: false, message: 'Invalid UPI PIN' });
        }

        const targetVpa = (upiVpa || user.upiVpa || '').trim();
        if (!isValidUpiVpa(targetVpa)) {
            return res.status(400).json({ success: false, message: 'Valid UPI ID required (e.g. shop@ybl)' });
        }
        if (targetVpa !== user.upiVpa) {
            await prisma.user.update({ where: { id: user.id }, data: { upiVpa: targetVpa } });
        }

        const key = idempotencyKey && idempotencyKey.trim().length > 0 ? idempotencyKey.trim() : crypto.randomUUID();
        const result = await withdrawToUpi(user.id, targetVpa, amount, key);
        if (!result.ok) {
            return res.status(400).json({
                success: false,
                message: result.reason || 'Withdrawal failed',
                payout: result.payout,
                remainingMerchantBalance: result.remainingBalance
            });
        }

        return res.json({
            success: true,
            message: `Transferred ₹${amount} to ${targetVpa}`,
            payout: result.payout,
            remainingMerchantBalance: result.remainingBalance
        });
    } catch (e: any) {
        console.error('UPI Withdraw Error:', e);
        return res.status(500).json({ success: false, message: 'Withdrawal error' });
    }
});

// Sync offline transactions (JWT required)
app.post('/api/sync', requireAuth, (req: AuthRequest, res: Response) =>
    syncTransactions(req, res, bankKeyPair.publicKey)
);

const PORT = process.env.PORT || 3000;
if (require.main === module) {
    app.listen(PORT, () => {
        console.log(`Real Bank Backend listening on port ${PORT}`);
    });
}

export { app };
