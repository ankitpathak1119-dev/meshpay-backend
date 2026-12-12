import assert from 'assert';
import crypto from 'crypto';
import { signAuthToken, verifyAuthToken } from './auth';
import {
    generateKeys,
    hashPin,
    issueTokenBundle,
    splitIntoDenominations,
    verifyPin,
    verifyTokenSignature
} from './crypto';
import { validateOfflineTransaction } from './sync';
import { isValidUpiVpa, upiProvider } from './upiProvider';

function runUnitTests() {
    console.log('--- Starting MeshPay Crypto, Auth & UPI Sandbox Tests ---');

    // 1. Key generation (prime256v1) & token bundle issuance
    const bankKeys = generateKeys();
    const bundle = issueTokenBundle(2000, bankKeys.privateKey);
    const total = bundle.reduce((sum, t) => sum + t.amount, 0);
    assert.strictEqual(total, 2000, 'Issued bundle must sum to requested amount');
    assert.ok(bundle.some((t) => t.amount === 1), 'Bundle must include ₹1 change note');
    assert.deepStrictEqual(
        splitIntoDenominations(350),
        [50, 20, 10, 10, 5, 2, 2, 1, 200, 50],
        'Small amount denomination split with ₹1..₹100 change kit'
    );
    console.log(`[PASS] Issued ₹2000 as ${bundle.length} signed P-256 tokens (down to ₹1).`);

    // 2. Signature verification & tamper rejection
    const sampleToken = bundle[0];
    assert.strictEqual(verifyTokenSignature(sampleToken, bankKeys.publicKey), true, 'Valid token must verify');
    assert.strictEqual(
        verifyTokenSignature({ ...sampleToken, amount: sampleToken.amount + 100 }, bankKeys.publicKey),
        false,
        'Tampered amount must fail'
    );
    assert.strictEqual(
        verifyTokenSignature({ ...sampleToken, expiryDate: Date.now() - 1000 }, bankKeys.publicKey),
        false,
        'Expired token must fail'
    );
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

    const badHashResult = validateOfflineTransaction({ ...validTx, hash: '0'.repeat(64) }, bankKeys.publicKey);
    assert.strictEqual(badHashResult.ok, false);
    assert.strictEqual(badHashResult.reason, 'Invalid hash chain');
    console.log('[PASS] Hash-chain validation passed.');

    // 4. PIN hashing & JWT round-trip
    const hashed = hashPin('4589');
    assert.strictEqual(verifyPin('4589', hashed), true);
    assert.strictEqual(verifyPin('0000', hashed), false);
    const jwtToken = signAuthToken('user_abc');
    assert.strictEqual(verifyAuthToken(jwtToken), 'user_abc');
    assert.strictEqual(verifyAuthToken(`${jwtToken}tamper`), null);
    console.log('[PASS] scrypt PIN & JWT auth checks passed.');

    // 5. UPI Sandbox order, HMAC webhook verification, and payout + fail@ reversal
    const order = upiProvider.createUpiCollectOrder('12345678-abcd-efgh', 500);
    assert.ok(order.upiUri.startsWith('upi://pay?'));
    const webhookBody = JSON.stringify({ providerOrderId: order.providerOrderId, providerPaymentId: 'pay_1', amount: 500 });
    const sig = upiProvider.signWebhookPayload(webhookBody);
    assert.strictEqual(upiProvider.verifyWebhookSignature(webhookBody, sig), true);
    assert.strictEqual(upiProvider.verifyWebhookSignature(webhookBody, '00'.repeat(32)), false);

    assert.strictEqual(isValidUpiVpa('shop@ybl'), true);
    assert.strictEqual(isValidUpiVpa('invalid-vpa'), false);

    const okPayout = upiProvider.initiateUpiPayout('shop@ybl', 300, 'idem-1');
    assert.strictEqual(okPayout.status, 'PROCESSED');
    assert.ok(okPayout.utr?.startsWith('SBXUTR'));

    const failPayout = upiProvider.initiateUpiPayout('fail@upi', 300, 'idem-2');
    assert.strictEqual(failPayout.status, 'REVERSED');
    console.log('[PASS] UPI Sandbox order, HMAC webhook, VPA, and payout checks passed.');

    console.log('--- All Backend Unit Tests Passed ---');
}

runUnitTests();
