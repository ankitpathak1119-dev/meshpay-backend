import assert from 'assert';
import crypto from 'crypto';
import {
    generateKeys,
    hashPin,
    issueTokenBundle,
    splitIntoDenominations,
    verifyPin,
    verifyTokenSignature
} from './crypto';
import { validateOfflineTransaction } from './sync';

function runUnitTests() {
    console.log('--- Starting MeshPay Crypto & Sync Unit Tests ---');

    // 1. Key generation (prime256v1) & token bundle issuance
    const bankKeys = generateKeys();
    const bundle = issueTokenBundle(2000, bankKeys.privateKey);
    const total = bundle.reduce((sum, t) => sum + t.amount, 0);
    assert.strictEqual(total, 2000, 'Issued bundle must sum to requested amount');
    assert.ok(bundle.includes(bundle.find(t => t.amount === 1)!), 'Bundle must include ₹1 change note');
    assert.deepStrictEqual(
        splitIntoDenominations(350),
        [50, 20, 10, 10, 5, 2, 2, 1, 200, 50],
        'Small amount denomination split with ₹1..₹100 change kit'
    );
    assert.strictEqual(
        splitIntoDenominations(500).reduce((a, b) => a + b, 0),
        500,
        '₹500 bundle sum check'
    );
    console.log(`[PASS] Issued ₹2000 as ${bundle.length} signed P-256 tokens (down to ₹1).`);

    // 2. Signature verification & tamper rejection
    const sampleToken = bundle[0];
    assert.strictEqual(verifyTokenSignature(sampleToken, bankKeys.publicKey), true, 'Valid token must verify');

    const tamperedAmount = { ...sampleToken, amount: sampleToken.amount + 100 };
    assert.strictEqual(verifyTokenSignature(tamperedAmount, bankKeys.publicKey), false, 'Tampered amount must fail');

    const expiredToken = { ...sampleToken, expiryDate: Date.now() - 1000 };
    assert.strictEqual(verifyTokenSignature(expiredToken, bankKeys.publicKey), false, 'Expired token must fail');
    console.log('[PASS] ECDSA signature & expiry checks passed.');

    // 3. Offline hash-chain validation
    const prevHash = 'GENESIS_HASH';
    const receiverId = 'merchant_bob';
    const payload = `${prevHash}:${sampleToken.id}:${receiverId}:${sampleToken.amount}`;
    const hash = crypto.createHash('sha256').update(payload).digest('hex');

    const validTx = {
        tokenId: sampleToken.id,
        amount: sampleToken.amount,
        issueDate: sampleToken.issueDate,
        expiryDate: sampleToken.expiryDate,
        receiverId,
        hash,
        previousHash: prevHash,
        signature: sampleToken.signature
    };
    assert.deepStrictEqual(validateOfflineTransaction(validTx, bankKeys.publicKey), { ok: true });

    const badHashTx = { ...validTx, hash: '0'.repeat(64) };
    const badHashResult = validateOfflineTransaction(badHashTx, bankKeys.publicKey);
    assert.strictEqual(badHashResult.ok, false);
    assert.strictEqual(badHashResult.reason, 'Invalid hash chain');
    console.log('[PASS] Hash-chain validation passed.');

    // 4. PIN hashing verification
    const hashed = hashPin('4589');
    assert.strictEqual(verifyPin('4589', hashed), true);
    assert.strictEqual(verifyPin('0000', hashed), false);
    console.log('[PASS] scrypt PIN hashing passed.');

    console.log('--- All Backend Unit Tests Passed ---');
}

runUnitTests();
