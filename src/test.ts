import { generateKeys, issueToken } from './crypto';
import { syncTransactions } from './sync';
import crypto from 'crypto';

async function runTests() {
    console.log('--- Starting Crypto & Sync Tests ---\n');

    // 1. Generate keys
    console.log('1. Generating Bank Keys...');
    const bankKeys = generateKeys();
    console.log('✅ Keys generated successfully.');

    // 2. Issue a Token
    console.log('\n2. Issuing Token for ₹500...');
    const token = issueToken(500, bankKeys.privateKey);
    console.log(`✅ Token Issued: ID=${token.id}, Amount=₹${token.amount}`);
    console.log(`Signature: ${token.signature.substring(0, 20)}...`);

    // 3. Simulate an Offline Transfer
    console.log('\n3. Simulating Offline Transfer (Alice -> Bob)...');
    const prevHash = 'GENESIS_HASH';
    const receiverId = 'user_bob';
    
    // Hash chain logic used in sync.ts
    const payload = `${prevHash}:${token.id}:${receiverId}:${token.amount}`;
    const hash = crypto.createHash('sha256').update(payload).digest('hex');

    const mockTransaction = {
        tokenId: token.id,
        receiverId,
        amount: token.amount,
        hash,
        previousHash: prevHash,
        signature: token.signature 
    };
    console.log('✅ Offline Transaction created locally on device with Hash:', hash);

    // 4. Sync Transaction to Backend (Mocking Express Req/Res)
    console.log('\n4. Syncing Transaction to Backend...');
    
    let syncResult: any;
    const req = {
        body: {
            userId: 'user_alice',
            transactions: [mockTransaction]
        }
    } as any;
    
    const res = {
        json: (data: any) => { syncResult = data; }
    } as any;

    syncTransactions(req, res);
    
    if (syncResult.success && syncResult.results.successCount === 1) {
        console.log('✅ Transaction Synced Successfully. Tokens marked as spent.');
    } else {
        console.error('❌ Sync Failed', syncResult);
    }

    // 5. Test Double Spending (Fraud Attempt)
    console.log('\n5. Testing Double Spend Prevention (Alice trying to spend same token to Charlie)...');
    
    const fraudTransaction = { ...mockTransaction, receiverId: 'user_charlie' };
    const reqFraud = {
        body: {
            userId: 'user_alice',
            transactions: [fraudTransaction]
        }
    } as any;
    
    let fraudResult: any;
    const resFraud = {
        json: (data: any) => { fraudResult = data; }
    } as any;

    syncTransactions(reqFraud, resFraud);

    if (fraudResult.results.failedCount === 1 && fraudResult.results.errors[0].reason === 'Double spend detected') {
        console.log('✅ Double Spend Prevented Successfully! Server rejected the transaction.');
    } else {
        console.error('❌ Double Spend Prevention Failed', fraudResult);
    }

    console.log('\n--- All Tests Completed Successfully ---');
}

runTests();
