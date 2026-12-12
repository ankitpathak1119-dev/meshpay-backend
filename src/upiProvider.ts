import crypto from 'crypto';

const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET || 'meshpay-dev-webhook-secret';
const MERCHANT_SANDBOX_VPA = process.env.SANDBOX_MERCHANT_VPA || 'meshpay@sandbox';

export interface CreatedUpiOrder {
    providerOrderId: string;
    upiUri: string;
}

export interface UpiPayoutResult {
    status: 'PROCESSED' | 'REVERSED';
    utr?: string;
    failureReason?: string;
}

export interface UpiProvider {
    createUpiCollectOrder(orderId: string, amount: number): CreatedUpiOrder;
    verifyWebhookSignature(rawPayload: string, signatureHex: string): boolean;
    signWebhookPayload(rawPayload: string): string;
    initiateUpiPayout(upiVpa: string, amount: number, idempotencyKey: string): UpiPayoutResult;
}

const VPA_REGEX = /^[a-zA-Z0-9._-]{2,}@[a-zA-Z0-9.-]{2,}$/;

export function isValidUpiVpa(vpa: string): boolean {
    return VPA_REGEX.test(vpa.trim());
}

/**
 * Built-in free Sandbox UPI Provider implementing HMAC-SHA256 webhooks and
 * instant UTR payouts. Replace with Razorpay/Cashfree adapter when live keys are ready.
 */
export class SandboxUpiProvider implements UpiProvider {
    createUpiCollectOrder(orderId: string, amount: number): CreatedUpiOrder {
        const providerOrderId = `order_sbx_${orderId.replace(/-/g, '').slice(0, 14)}`;
        const upiUri =
            `upi://pay?pa=${encodeURIComponent(MERCHANT_SANDBOX_VPA)}` +
            `&pn=${encodeURIComponent('MeshPay Escrow')}` +
            `&tr=${encodeURIComponent(providerOrderId)}` +
            `&tn=${encodeURIComponent('MeshPay Wallet Load')}` +
            `&am=${amount}` +
            `&cu=INR`;
        return { providerOrderId, upiUri };
    }

    signWebhookPayload(rawPayload: string): string {
        return crypto.createHmac('sha256', WEBHOOK_SECRET).update(rawPayload).digest('hex');
    }

    verifyWebhookSignature(rawPayload: string, signatureHex: string): boolean {
        if (!signatureHex || !/^[0-9a-fA-F]+$/.test(signatureHex)) {
            return false;
        }
        const expected = this.signWebhookPayload(rawPayload);
        const a = Buffer.from(expected, 'hex');
        const b = Buffer.from(signatureHex, 'hex');
        if (a.length !== b.length) return false;
        return crypto.timingSafeEqual(a, b);
    }

    initiateUpiPayout(upiVpa: string, amount: number, idempotencyKey: string): UpiPayoutResult {
        if (!isValidUpiVpa(upiVpa) || amount <= 0) {
            return { status: 'REVERSED', failureReason: 'Invalid UPI VPA or amount' };
        }
        // Allow testing failure auto-reversal explicitly using fail@...
        if (upiVpa.trim().toLowerCase().startsWith('fail@')) {
            return { status: 'REVERSED', failureReason: 'Sandbox bank rejected beneficiary VPA' };
        }
        const suffix = crypto
            .createHash('sha256')
            .update(`${idempotencyKey}:${Date.now()}`)
            .digest('hex')
            .slice(0, 10)
            .toUpperCase();
        return {
            status: 'PROCESSED',
            utr: `SBXUTR${suffix}`
        };
    }
}

export const upiProvider: UpiProvider = new SandboxUpiProvider();
