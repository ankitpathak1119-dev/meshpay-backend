import { Request, Response } from 'express';
import crypto from 'crypto';
import { prisma } from './index';
import { verifyTokenSignature } from './crypto';

export interface SyncTransactionInput {
    tokenId: string;
    amount: number;
    issueDate: number;
    expiryDate: number;
    senderId?: string;
    receiverId: string;
    hash: string;
    previousHash: string;
    signature: string;
}

export interface SyncValidationResult {
    ok: boolean;
    reason?: string;
}

/** Pure cryptographic and hash-chain validation for an offline transaction. */
export function validateOfflineTransaction(
    tx: SyncTransactionInput,
    bankPublicKey: string,
    now: number = Date.now()
): SyncValidationResult {
    if (!tx || !tx.tokenId || !tx.receiverId || !tx.hash || !tx.previousHash || !tx.signature) {
        return { ok: false, reason: 'Missing required transaction fields' };
    }
    if (!Number.isInteger(tx.amount) || tx.amount <= 0) {
        return { ok: false, reason: 'Invalid token amount' };
    }

    // 1. Verify Bank ECDSA signature and token expiry
    const isSigValid = verifyTokenSignature(
        {
            id: tx.tokenId,
            amount: tx.amount,
            issueDate: tx.issueDate,
            expiryDate: tx.expiryDate,
            signature: tx.signature
        },
        bankPublicKey,
        now
    );
    if (!isSigValid) {
        return { ok: false, reason: 'Invalid or expired bank signature' };
    }

    // 2. Verify SHA-256 hash chain link
    const payload = `${tx.previousHash}:${tx.tokenId}:${tx.receiverId}:${tx.amount}`;
    const computedHash = crypto.createHash('sha256').update(payload).digest('hex');
    if (computedHash !== tx.hash) {
        return { ok: false, reason: 'Invalid hash chain' };
    }

    return { ok: true };
}

/** Endpoint to validate and settle offline transactions onto the global ledger. */
export const syncTransactions = async (req: Request, res: Response, bankPublicKey: string) => {
    const { userId, transactions } = req.body as {
        userId?: string;
        transactions?: SyncTransactionInput[];
    };

    if (!userId || !Array.isArray(transactions)) {
        return res.status(400).json({ success: false, message: 'userId and transactions array required' });
    }

    let successCount = 0;
    let failedCount = 0;
    const syncedTokenIds: string[] = [];
    const errors: Array<{ tokenId?: string; reason: string }> = [];

    for (const tx of transactions) {
        try {
            const validation = validateOfflineTransaction(tx, bankPublicKey);
            if (!validation.ok) {
                failedCount++;
                errors.push({ tokenId: tx?.tokenId, reason: validation.reason || 'Validation failed' });
                continue;
            }

            const senderId = tx.senderId || userId;

            // 3. Check Double Spend in global ledger
            const existingTx = await prisma.transaction.findUnique({ where: { tokenId: tx.tokenId } });
            if (existingTx) {
                failedCount++;
                errors.push({ tokenId: tx.tokenId, reason: 'Double spend detected' });
                continue;
            }

            // 4. Verify sender and receiver exist before settlement
            const [senderUser, receiverUser] = await Promise.all([
                prisma.user.findUnique({ where: { id: senderId } }),
                prisma.user.findUnique({ where: { id: tx.receiverId } })
            ]);

            if (!senderUser || !receiverUser) {
                failedCount++;
                errors.push({ tokenId: tx.tokenId, reason: 'Sender or receiver account not registered' });
                continue;
            }

            // 5. Atomically record spent token and credit receiver
            await prisma.$transaction([
                prisma.transaction.create({
                    data: {
                        tokenId: tx.tokenId,
                        amount: tx.amount,
                        senderId,
                        receiverId: tx.receiverId,
                        hash: tx.hash,
                        previousHash: tx.previousHash,
                        signature: tx.signature
                    }
                }),
                prisma.user.update({
                    where: { id: tx.receiverId },
                    data: { balance: { increment: tx.amount } }
                })
            ]);

            successCount++;
            syncedTokenIds.push(tx.tokenId);
        } catch (e: any) {
            console.error('Sync Tx Error:', e);
            failedCount++;
            errors.push({ tokenId: tx?.tokenId, reason: 'DB insertion error' });
        }
    }

    res.json({
        success: true,
        message: 'Sync complete',
        results: {
            successCount,
            failedCount,
            syncedTokenIds,
            errors
        }
    });
};
