import crypto from 'crypto';
import fs from 'fs';
import path from 'path';

export interface Token {
    id: string;
    amount: number;
    issueDate: number;
    expiryDate: number;
    signature: string;
}

export interface KeyPair {
    publicKey: string;
    privateKey: string;
}

const DEV_KEY_FILE = path.join(__dirname, '..', '.dev-bank-keys.json');
const TOKEN_TTL_MS = 7 * 24 * 60 * 60 * 1000;

/** Generate Bank ECDSA Key Pair (NIST P-256 / prime256v1 for native Android compatibility). */
export function generateKeys(): KeyPair {
    return crypto.generateKeyPairSync('ec', {
        namedCurve: 'prime256v1',
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });
}

/**
 * Load persistent Bank ECDSA keys from BANK_PUBLIC_KEY / BANK_PRIVATE_KEY env vars,
 * falling back to a local .dev-bank-keys.json file so restarts do not invalidate tokens.
 */
export function loadOrCreateBankKeys(): KeyPair {
    const envPriv = process.env.BANK_PRIVATE_KEY?.replace(/\\n/g, '\n');
    const envPub = process.env.BANK_PUBLIC_KEY?.replace(/\\n/g, '\n');

    if (envPriv && envPub) {
        return { privateKey: envPriv, publicKey: envPub };
    }

    if (fs.existsSync(DEV_KEY_FILE)) {
        try {
            const parsed = JSON.parse(fs.readFileSync(DEV_KEY_FILE, 'utf8'));
            if (parsed.privateKey && parsed.publicKey) {
                return parsed;
            }
        } catch {
            // Fall through to regenerate
        }
    }

    const keys = generateKeys();
    try {
        fs.writeFileSync(DEV_KEY_FILE, JSON.stringify(keys, null, 2), 'utf8');
    } catch {
        // Ignore read-only filesystem errors in ephemeral containers
    }
    console.warn('[MeshPay] Using generated dev bank keypair. Set BANK_PRIVATE_KEY and BANK_PUBLIC_KEY in production.');
    return keys;
}

export function buildTokenPayload(id: string, amount: number, issueDate: number, expiryDate: number): string {
    return `${id}:${amount}:${issueDate}:${expiryDate}`;
}

/** Issue a single bank-signed offline token. */
export function issueToken(amount: number, privateKey: string): Token {
    const id = crypto.randomUUID();
    const issueDate = Date.now();
    const expiryDate = issueDate + TOKEN_TTL_MS;
    const payload = buildTokenPayload(id, amount, issueDate, expiryDate);

    const sign = crypto.createSign('SHA256');
    sign.update(payload);
    sign.end();
    const signature = sign.sign(privateKey, 'hex');

    return { id, amount, issueDate, expiryDate, signature };
}

/**
 * Split a withdrawal amount into practical offline denominations so customers
 * can pay smaller merchant bills without wasting an entire ₹2000 note.
 */
export function splitIntoDenominations(totalAmount: number): number[] {
    if (!Number.isInteger(totalAmount) || totalAmount <= 0) {
        return [];
    }

    // Reserve up to ₹500 for smaller change notes when withdrawing larger amounts
    const denominations: number[] = [];
    let remaining = totalAmount;

    if (remaining >= 1000) {
        const changeTarget = Math.min(500, remaining);
        const changeNotes = [200, 100, 100, 50, 50];
        for (const note of changeNotes) {
            if (remaining >= note && denominations.reduce((a, b) => a + b, 0) + note <= changeTarget) {
                denominations.push(note);
                remaining -= note;
            }
        }
    }

    const standardNotes = [500, 200, 100, 50, 20, 10, 5, 2, 1];
    for (const note of standardNotes) {
        while (remaining >= note) {
            denominations.push(note);
            remaining -= note;
        }
    }

    return denominations;
}

/** Issue a bundle of bank-signed tokens summing to totalAmount. */
export function issueTokenBundle(totalAmount: number, privateKey: string): Token[] {
    return splitIntoDenominations(totalAmount).map((noteAmount) => issueToken(noteAmount, privateKey));
}

/** Verify token ECDSA signature and expiry against the Bank public key. */
export function verifyTokenSignature(
    token: { id: string; amount: number; issueDate: number; expiryDate: number; signature: string },
    publicKey: string,
    now: number = Date.now()
): boolean {
    try {
        if (!token.id || !Number.isInteger(token.amount) || token.amount <= 0) {
            return false;
        }
        if (now > token.expiryDate) {
            return false;
        }
        const payload = buildTokenPayload(token.id, token.amount, token.issueDate, token.expiryDate);
        const verify = crypto.createVerify('SHA256');
        verify.update(payload);
        verify.end();
        return verify.verify(publicKey, token.signature, 'hex');
    } catch {
        return false;
    }
}

/** Hash a UPI PIN using scrypt with a random 16-byte salt. */
export function hashPin(pin: string): string {
    const salt = crypto.randomBytes(16).toString('hex');
    const derived = crypto.scryptSync(pin, salt, 32).toString('hex');
    return `${salt}:${derived}`;
}

/** Verify a UPI PIN against a stored scrypt hash (or legacy plain text prototype value). */
export function verifyPin(pin: string, storedHash: string): boolean {
    if (!storedHash.includes(':')) {
        return pin === storedHash;
    }
    const [salt, expectedHex] = storedHash.split(':');
    if (!salt || !expectedHex) {
        return false;
    }
    const derived = crypto.scryptSync(pin, salt, 32);
    const expected = Buffer.from(expectedHex, 'hex');
    if (derived.length !== expected.length) {
        return false;
    }
    return crypto.timingSafeEqual(derived, expected);
}
