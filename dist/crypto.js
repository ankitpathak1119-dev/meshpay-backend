"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.generateKeys = generateKeys;
exports.issueToken = issueToken;
const crypto_1 = __importDefault(require("crypto"));
// Generate Bank's ECDSA Key Pair
function generateKeys() {
    return crypto_1.default.generateKeyPairSync('ec', {
        namedCurve: 'secp256k1',
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });
}
// Issue a bank-signed offline token
function issueToken(amount, privateKey) {
    const id = crypto_1.default.randomUUID();
    const issueDate = Date.now();
    const expiryDate = issueDate + (7 * 24 * 60 * 60 * 1000); // 7 days expiry
    // Data to sign
    const payload = `${id}:${amount}:${issueDate}:${expiryDate}`;
    // Sign the token payload
    const sign = crypto_1.default.createSign('SHA256');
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
