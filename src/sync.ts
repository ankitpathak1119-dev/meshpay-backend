import { Request, Response } from 'express';
import crypto from 'crypto';
import { prisma } from './index';

// Endpoint to sync offline transactions
export const syncTransactions = async (req: Request, res: Response) => {
    const { userId, transactions } = req.body;

    let successCount = 0;
    let failedCount = 0;
    const errors: any[] = [];

    for (const tx of transactions) {
        try {
            // 1. Check Double Spend using real DB
            const existingTx = await prisma.transaction.findUnique({ where: { tokenId: tx.tokenId } });
            
            if (existingTx) {
                failedCount++;
                errors.push({ tx, reason: 'Double spend detected' });
                // In a real system, freeze fraudster's account here
                continue;
            }

            // 2. Verify hash chain locally
            const payload = `${tx.previousHash}:${tx.tokenId}:${tx.receiverId}:${tx.amount}`;
            const computedHash = crypto.createHash('sha256').update(payload).digest('hex');
            
            if (computedHash !== tx.hash) {
                failedCount++;
                errors.push({ tx, reason: 'Invalid hash chain' });
                continue;
            }

            // 3. Mark as spent and append to global ledger via DB Transaction
            await prisma.$transaction([
                prisma.transaction.create({
                    data: {
                        tokenId: tx.tokenId,
                        amount: tx.amount,
                        senderId: userId,
                        receiverId: tx.receiverId,
                        hash: tx.hash,
                        previousHash: tx.previousHash,
                        signature: tx.signature
                    }
                }),
                // Settle funds (Credit Receiver)
                prisma.user.update({
                    where: { id: tx.receiverId },
                    data: { balance: { increment: tx.amount } }
                })
            ]);
            
            successCount++;
        } catch (e) {
            console.error(e);
            failedCount++;
            errors.push({ tx, reason: 'DB insertion error' });
        }
    }

    res.json({
        success: true,
        message: 'Sync complete',
        results: {
            successCount,
            failedCount,
            errors
        }
    });
};
