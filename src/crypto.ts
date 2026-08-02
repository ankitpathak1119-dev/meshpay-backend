import crypto from 'crypto';

export interface Token {
    id: string;
    amount: number;
    issueDate: number;
    expiryDate: number;
    signature: string;
}

// Generate Bank's ECDSA Key Pair
export function generateKeys() {
    return crypto.generateKeyPairSync('ec', {
        namedCurve: 'secp256k1',
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });
}

// Issue a bank-signed offline token
export function issueToken(amount: number, privateKey: string): Token {
    const id = crypto.randomUUID();
    const issueDate = Date.now();
    const expiryDate = issueDate + (7 * 24 * 60 * 60 * 1000); // 7 days expiry

    // Data to sign
    const payload = `${id}:${amount}:${issueDate}:${expiryDate}`;

    // Sign the token payload
    const sign = crypto.createSign('SHA256');
    sign.update(payload);
    sign.end();
    const signature = sign.sign(privateKey, 'hex');

    return {
        id,
        amount,
        issueDate,
        expiryDate,
        signature
    };
}
