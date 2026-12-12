import { NextFunction, Request, Response } from 'express';
import jwt from 'jsonwebtoken';
import { prisma } from './index';
import { hashPin, verifyPin } from './crypto';

const JWT_SECRET = process.env.JWT_SECRET || 'meshpay-dev-jwt-secret-change-in-prod';
const JWT_EXPIRY = '7d';

export interface AuthRequest extends Request {
    userId?: string;
}

export function signAuthToken(userId: string): string {
    return jwt.sign({ sub: userId }, JWT_SECRET, { expiresIn: JWT_EXPIRY });
}

export function verifyAuthToken(token: string): string | null {
    try {
        const decoded = jwt.verify(token, JWT_SECRET) as { sub?: string };
        return typeof decoded.sub === 'string' && decoded.sub.length > 0 ? decoded.sub : null;
    } catch {
        return null;
    }
}

export function requireAuth(req: AuthRequest, res: Response, next: NextFunction) {
    const header = req.headers.authorization;
    if (!header || !header.startsWith('Bearer ')) {
        return res.status(401).json({ success: false, message: 'Missing Bearer authorization token' });
    }
    const token = header.slice('Bearer '.length).trim();
    const userId = verifyAuthToken(token);
    if (!userId) {
        return res.status(401).json({ success: false, message: 'Invalid or expired session token' });
    }
    req.userId = userId;
    next();
}

export async function loginHandler(req: Request, res: Response) {
    const { mobileNumber, upiPin } = req.body as { mobileNumber?: string; upiPin?: string };

    if (!mobileNumber || !/^\d{6,15}$/.test(mobileNumber.trim())) {
        return res.status(400).json({ success: false, message: 'Valid mobile number (6-15 digits) required' });
    }
    if (!upiPin || !/^\d{4,6}$/.test(upiPin.trim())) {
        return res.status(400).json({ success: false, message: '4-6 digit UPI PIN required' });
    }

    const cleanMobile = mobileNumber.trim();
    const cleanPin = upiPin.trim();

    try {
        let user = await prisma.user.findUnique({ where: { mobileNumber: cleanMobile } });
        if (!user) {
            user = await prisma.user.create({
                data: {
                    mobileNumber: cleanMobile,
                    upiPinHash: hashPin(cleanPin),
                    linkedBank: 'UPI Wallet (Sandbox)',
                    balance: 0
                }
            });
        } else if (!verifyPin(cleanPin, user.upiPinHash)) {
            return res.status(401).json({ success: false, message: 'Invalid UPI PIN' });
        }

        const token = signAuthToken(user.id);
        return res.json({
            success: true,
            token,
            userId: user.id,
            mobileNumber: user.mobileNumber,
            balance: user.balance,
            merchantBalance: user.merchantBalance,
            shopName: user.shopName,
            shopTagline: user.shopTagline,
            upiVpa: user.upiVpa,
            isFrozen: user.isFrozen,
            accounts: [{ bank: user.linkedBank, accNo: user.upiVpa || 'UPI Linked' }]
        });
    } catch (e: any) {
        console.error('Auth Login Error:', e);
        return res.status(500).json({ success: false, message: 'Authentication DB error' });
    }
}
