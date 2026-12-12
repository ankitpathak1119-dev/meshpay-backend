import crypto from 'crypto';
import { prisma } from './index';
import { isValidUpiVpa, upiProvider } from './upiProvider';

export async function creditUpiDeposit(
    providerOrderId: string,
    providerPaymentId: string,
    amount: number
): Promise<{ ok: boolean; balance?: number; alreadyProcessed?: boolean; reason?: string }> {
    return prisma.$transaction(async (tx) => {
        const order = await tx.fundingOrder.findUnique({ where: { providerOrderId } });
        if (!order) {
            return { ok: false, reason: 'Funding order not found' };
        }
        if (order.amount !== amount) {
            return { ok: false, reason: 'Amount mismatch on webhook' };
        }
        if (order.status === 'CAPTURED') {
            const user = await tx.user.findUnique({ where: { id: order.userId } });
            return { ok: true, balance: user?.balance ?? 0, alreadyProcessed: true };
        }

        const updatedUser = await tx.user.update({
            where: { id: order.userId },
            data: { balance: { increment: amount } }
        });

        await tx.fundingOrder.update({
            where: { id: order.id },
            data: { status: 'CAPTURED', providerPaymentId }
        });

        await tx.ledgerEntry.create({
            data: {
                userId: order.userId,
                type: 'UPI_DEPOSIT',
                amount,
                balanceAfter: updatedUser.balance,
                referenceId: `deposit_${order.id}`
            }
        });

        return { ok: true, balance: updatedUser.balance };
    });
}

export async function lockOfflineFunds(
    userId: string,
    amount: number
): Promise<{ ok: boolean; remainingBalance?: number; reason?: string }> {
    return prisma.$transaction(async (tx) => {
        const existingUser = await tx.user.findUnique({ where: { id: userId } });
        if (!existingUser) {
            return { ok: false, reason: 'User not found' };
        }
        if (existingUser.isFrozen) {
            return { ok: false, reason: 'Account frozen due to security hold' };
        }

        const updated = await tx.user.updateMany({
            where: { id: userId, isFrozen: false, balance: { gte: amount } },
            data: { balance: { decrement: amount } }
        });

        if (updated.count === 0) {
            return { ok: false, reason: 'Insufficient balance. Add money via UPI first.' };
        }

        const refreshed = await tx.user.findUnique({ where: { id: userId } });
        const remainingBalance = refreshed?.balance ?? (existingUser.balance - amount);

        await tx.ledgerEntry.create({
            data: {
                userId,
                type: 'OFFLINE_LOCK',
                amount: -amount,
                balanceAfter: remainingBalance,
                referenceId: `lock_${crypto.randomUUID()}`
            }
        });

        return { ok: true, remainingBalance };
    });
}

export async function settleOfflineToken(params: {
    tokenId: string;
    amount: number;
    senderId: string;
    receiverId: string;
    hash: string;
    previousHash: string;
    signature: string;
}): Promise<{ ok: boolean; alreadySynced?: boolean; reason?: string }> {
    const { tokenId, amount, senderId, receiverId, hash, previousHash, signature } = params;

    return prisma.$transaction(async (tx) => {
        const existingTx = await tx.transaction.findUnique({ where: { tokenId } });
        if (existingTx) {
            if (
                existingTx.senderId === senderId &&
                existingTx.receiverId === receiverId &&
                existingTx.hash === hash
            ) {
                return { ok: true, alreadySynced: true };
            }
            // Conflicting spend attempt: freeze fraudster account
            await tx.user.updateMany({
                where: { id: senderId },
                data: { isFrozen: true }
            });
            return { ok: false, reason: 'Double spend detected' };
        }

        const [senderUser, receiverUser] = await Promise.all([
            tx.user.findUnique({ where: { id: senderId } }),
            tx.user.findUnique({ where: { id: receiverId } })
        ]);

        if (!senderUser || !receiverUser) {
            return { ok: false, reason: 'Sender or receiver account not registered' };
        }

        await tx.transaction.create({
            data: {
                tokenId,
                amount,
                senderId,
                receiverId,
                hash,
                previousHash,
                signature
            }
        });

        const updatedReceiver = await tx.user.update({
            where: { id: receiverId },
            data: { merchantBalance: { increment: amount } }
        });

        await tx.ledgerEntry.create({
            data: {
                userId: receiverId,
                type: 'OFFLINE_SETTLE',
                amount,
                balanceAfter: updatedReceiver.merchantBalance,
                referenceId: `settle_${tokenId}`
            }
        });

        return { ok: true };
    });
}

export async function withdrawToUpi(
    userId: string,
    upiVpa: string,
    amount: number,
    idempotencyKey: string
): Promise<{
    ok: boolean;
    payout?: { id: string; status: string; utr?: string | null; failureReason?: string | null; amount: number; upiVpa: string };
    remainingBalance?: number;
    reason?: string;
}> {
    const cleanVpa = upiVpa.trim();
    if (!isValidUpiVpa(cleanVpa)) {
        return { ok: false, reason: 'Invalid UPI ID format (e.g. name@ybl)' };
    }
    if (!Number.isInteger(amount) || amount <= 0) {
        return { ok: false, reason: 'Valid integer withdrawal amount required' };
    }

    // 1. Idempotency check + atomic balance debit
    const debitResult = await prisma.$transaction(async (tx) => {
        const existingPayout = await tx.payoutOrder.findUnique({ where: { idempotencyKey } });
        if (existingPayout) {
            const user = await tx.user.findUnique({ where: { id: userId } });
            return { idempotent: true, payout: existingPayout, balance: user?.merchantBalance ?? 0 };
        }

        const user = await tx.user.findUnique({ where: { id: userId } });
        if (!user) return { error: 'User not found' };
        if (user.isFrozen) return { error: 'Account frozen due to security hold' };

        const updated = await tx.user.updateMany({
            where: { id: userId, isFrozen: false, merchantBalance: { gte: amount } },
            data: { merchantBalance: { decrement: amount } }
        });
        if (updated.count === 0) {
            return { error: 'Insufficient merchant settled balance' };
        }

        const refreshed = await tx.user.findUnique({ where: { id: userId } });
        const balanceAfter = refreshed?.merchantBalance ?? (user.merchantBalance - amount);

        const payout = await tx.payoutOrder.create({
            data: {
                userId,
                upiVpa: cleanVpa,
                amount,
                idempotencyKey,
                status: 'PROCESSING'
            }
        });

        await tx.ledgerEntry.create({
            data: {
                userId,
                type: 'UPI_PAYOUT',
                amount: -amount,
                balanceAfter,
                referenceId: `payout_${idempotencyKey}`
            }
        });

        return { idempotent: false, payout, balance: balanceAfter };
    });

    if ('error' in debitResult) {
        return { ok: false, reason: debitResult.error };
    }
    if (debitResult.idempotent) {
        return { ok: true, payout: debitResult.payout, remainingBalance: debitResult.balance };
    }

    // 2. Call UPI Provider payout
    const providerResult = upiProvider.initiateUpiPayout(cleanVpa, amount, idempotencyKey);

    if (providerResult.status === 'PROCESSED') {
        const finalized = await prisma.payoutOrder.update({
            where: { id: debitResult.payout.id },
            data: { status: 'PROCESSED', utr: providerResult.utr }
        });
        return { ok: true, payout: finalized, remainingBalance: debitResult.balance };
    }

    // 3. Auto-reverse failed payout back into Merchant balance
    const reversed = await prisma.$transaction(async (tx) => {
        const refundedUser = await tx.user.update({
            where: { id: userId },
            data: { merchantBalance: { increment: amount } }
        });

        const updatedPayout = await tx.payoutOrder.update({
            where: { id: debitResult.payout.id },
            data: {
                status: 'REVERSED',
                failureReason: providerResult.failureReason || 'UPI payout failed'
            }
        });

        await tx.ledgerEntry.create({
            data: {
                userId,
                type: 'PAYOUT_REVERSAL',
                amount,
                balanceAfter: refundedUser.merchantBalance,
                referenceId: `reversal_${idempotencyKey}`
            }
        });

        return { updatedPayout, balance: refundedUser.merchantBalance };
    });

    return {
        ok: false,
        payout: reversed.updatedPayout,
        remainingBalance: reversed.balance,
        reason: providerResult.failureReason || 'UPI payout reversed'
    };
}
