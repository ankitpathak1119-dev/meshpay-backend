import { Response } from 'express';
import crypto from 'crypto';
import { AuthRequest } from './auth';
import { verifyTokenSignature } from './crypto';
import { settleOfflineToken } from './ledgerService';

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

    const payload = `${tx.previousHash}:${tx.tokenId}:${tx.receiverId}:${tx.amount}`;
    const computedHash = crypto.createHash('sha256').update(payload).digest('hex');
    if (computedHash !== tx.hash) {
        return { ok: false, reason: 'Invalid hash chain' };
    }

    return { ok: true };
}

/** Endpoint to validate and settle offline transactions onto the escrow ledger. */
export const syncTransactions = async (req: AuthRequest, res: Response, bankPublicKey: string) => {
    const authUserId = req.userId;
    const { transactions } = req.body as {
        transactions?: SyncTransactionInput[];
    };

    if (!authUserId || !Array.isArray(transactions)) {
        return res.status(400).json({ success: false, message: 'Authenticated user and transactions array required' });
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

            if (tx.receiverId !== authUserId) {
                failedCount++;
                errors.push({ tokenId: tx.tokenId, reason: 'Receiver ID mismatch with authenticated merchant' });
                continue;
            }

            const senderId = tx.senderId || authUserId;
            const settled = await settleOfflineToken({
                tokenId: tx.tokenId,
                amount: tx.amount,
                senderId,
                receiverId: tx.receiverId,
                hash: tx.hash,
                previousHash: tx.previousHash,
                signature: tx.signature
            });

            if (!settled.ok) {
                failedCount++;
                errors.push({ tokenId: tx.tokenId, reason: settled.reason || 'Settlement rejected' });
                continue;
            }

            successCount++;
            syncedTokenIds.push(tx.tokenId);
        } catch (e: any) {
            console.error('Sync Tx Error:', e);
            failedCount++;
            errors.push({ tokenId: tx?.tokenId, reason: 'DB insertion error' });
        }
    }

    return res.json({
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
