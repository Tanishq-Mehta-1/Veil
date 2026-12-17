import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { argon2idAsync } from '@noble/hashes/argon2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { randomBytes } from '@noble/hashes/utils.js';

const utf8 = new TextEncoder();
const KDF = { memoryKiB: 19456, iterations: 2, parallelism: 1 } as const;
const MAX_RECORD_BYTES = 64 * 1024;

type PassphraseWrap = {
    algorithm: 'xchacha20poly1305'; kdf: 'argon2id-v19';
    memoryKiB: number; iterations: number; parallelism: number;
    salt: string; nonce: string; ciphertext: string;
};
type RecoveryWrap = {
    algorithm: 'xchacha20poly1305'; kdf: 'hkdf-sha256';
    salt: string; nonce: string; ciphertext: string;
};
export type VaultHeaderV2 = {
    formatVersion: 2; vaultId: string; revision: number;
    passphraseWrap: PassphraseWrap; recoveryWrap: RecoveryWrap;
};
export type RecordEnvelopeV2 = {
    formatVersion: 2; recordId: string; nonce: string; ciphertext: string;
};

function encode(bytes: Uint8Array): string {
    let binary = '';
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function decode(value: string, length?: number, maxLength = 64 * 1024 + 16): Uint8Array {
    if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value) || value.length > Math.ceil(maxLength * 4 / 3)) {
        throw new Error('Invalid Base64url field.');
    }
    const binary = atob(value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - value.length % 4) % 4));
    if (binary.length > maxLength) throw new Error('Field too large.');
    const bytes = Uint8Array.from(binary, char => char.charCodeAt(0));
    if (encode(bytes) !== value || (length !== undefined && bytes.length !== length)) throw new Error('Invalid field length or encoding.');
    return bytes;
}

function context(label: string, vaultId: Uint8Array, recordId?: Uint8Array): Uint8Array {
    const prefix = utf8.encode(label);
    const result = new Uint8Array(prefix.length + vaultId.length + (recordId?.length ?? 0));
    result.set(prefix);
    result.set(vaultId, prefix.length);
    if (recordId) result.set(recordId, prefix.length + vaultId.length);
    return result;
}

function seal(key: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): { nonce: string; ciphertext: string } {
    if (key.length !== 32) throw new Error('Invalid key length.');
    const nonce = randomBytes(24);
    return { nonce: encode(nonce), ciphertext: encode(xchacha20poly1305(key, nonce, aad).encrypt(plaintext)) };
}

function open(key: Uint8Array, nonce: string, ciphertext: string, aad: Uint8Array, maxPlaintext = 32): Uint8Array {
    const encrypted = decode(ciphertext, undefined, maxPlaintext + 16);
    if (encrypted.length < 16) throw new Error('Invalid ciphertext.');
    return xchacha20poly1305(key, decode(nonce, 24), aad).decrypt(encrypted);
}

function validateHeader(header: VaultHeaderV2): Uint8Array {
    if (header?.formatVersion !== 2 || !Number.isSafeInteger(header.revision) || header.revision < 1) throw new Error('Unsupported vault header.');
    const vaultId = decode(header.vaultId, 16);
    const pass = header.passphraseWrap;
    const recovery = header.recoveryWrap;
    if (!pass || pass.algorithm !== 'xchacha20poly1305' || pass.kdf !== 'argon2id-v19'
        || pass.memoryKiB !== KDF.memoryKiB || pass.iterations !== KDF.iterations || pass.parallelism !== KDF.parallelism
        || !recovery || recovery.algorithm !== 'xchacha20poly1305' || recovery.kdf !== 'hkdf-sha256') {
        throw new Error('Unsupported vault wrapper.');
    }
    decode(pass.salt, 16); decode(pass.nonce, 24); decode(pass.ciphertext, 48);
    decode(recovery.salt, 32); decode(recovery.nonce, 24); decode(recovery.ciphertext, 48);
    return vaultId;
}

async function passphraseKey(passphrase: string, salt: Uint8Array): Promise<Uint8Array> {
    if (!passphrase) throw new Error('Vault passphrase required.');
    return argon2idAsync(passphrase, salt, { m: KDF.memoryKiB, t: KDF.iterations, p: KDF.parallelism, dkLen: 32, version: 0x13 });
}

function recoveryKey(secret: Uint8Array, salt: Uint8Array): Uint8Array {
    return hkdf(sha256, secret, salt, utf8.encode('veil:v2:recovery-wrap'), 32);
}

async function makePassphraseWrap(passphrase: string, dek: Uint8Array, vaultId: Uint8Array): Promise<PassphraseWrap> {
    const salt = randomBytes(16);
    const key = await passphraseKey(passphrase, salt);
    try {
        const wrapped = seal(key, dek, context('veil:v2:wrap:passphrase:', vaultId));
        if (!open(key, wrapped.nonce, wrapped.ciphertext, context('veil:v2:wrap:passphrase:', vaultId)).every((byte, i) => byte === dek[i])) {
            throw new Error('Passphrase wrapper verification failed.');
        }
        return { algorithm: 'xchacha20poly1305', kdf: 'argon2id-v19', ...KDF, salt: encode(salt), ...wrapped };
    } finally { key.fill(0); }
}

export async function createVaultV2(passphrase: string): Promise<{ header: VaultHeaderV2; recoveryCode: string; key: Uint8Array }> {
    const key = randomBytes(32);
    const vaultId = randomBytes(16);
    const secret = randomBytes(32);
    try {
        const passphraseWrap = await makePassphraseWrap(passphrase, key, vaultId);
        const salt = randomBytes(32);
        const recoveryKek = recoveryKey(secret, salt);
        let recoveryWrap: RecoveryWrap;
        try {
            const wrapped = seal(recoveryKek, key, context('veil:v2:wrap:recovery:', vaultId));
            if (!open(recoveryKek, wrapped.nonce, wrapped.ciphertext, context('veil:v2:wrap:recovery:', vaultId)).every((byte, i) => byte === key[i])) {
                throw new Error('Recovery wrapper verification failed.');
            }
            recoveryWrap = { algorithm: 'xchacha20poly1305', kdf: 'hkdf-sha256', salt: encode(salt), ...wrapped };
        } finally { recoveryKek.fill(0); }
        const header: VaultHeaderV2 = { formatVersion: 2, vaultId: encode(vaultId), revision: 1, passphraseWrap, recoveryWrap };
        return { header, recoveryCode: encode(secret), key };
    } catch (error) { key.fill(0); throw error; }
    finally { secret.fill(0); }
}

export async function unlockWithPassphraseV2(header: VaultHeaderV2, passphrase: string): Promise<Uint8Array> {
    const vaultId = validateHeader(header);
    const wrap = header.passphraseWrap;
    const kek = await passphraseKey(passphrase, decode(wrap.salt, 16));
    try { return open(kek, wrap.nonce, wrap.ciphertext, context('veil:v2:wrap:passphrase:', vaultId)); }
    finally { kek.fill(0); }
}

export function unlockWithRecoveryV2(header: VaultHeaderV2, recoveryCode: string): Uint8Array {
    const vaultId = validateHeader(header);
    const secret = decode(recoveryCode, 32);
    const wrap = header.recoveryWrap;
    const kek = recoveryKey(secret, decode(wrap.salt, 32));
    try { return open(kek, wrap.nonce, wrap.ciphertext, context('veil:v2:wrap:recovery:', vaultId)); }
    finally { secret.fill(0); kek.fill(0); }
}

export async function resetPassphraseV2(header: VaultHeaderV2, recoveryCode: string, newPassphrase: string): Promise<VaultHeaderV2> {
    const vaultId = validateHeader(header);
    const key = unlockWithRecoveryV2(header, recoveryCode);
    try {
        const passphraseWrap = await makePassphraseWrap(newPassphrase, key, vaultId);
        return { ...header, passphraseWrap }; // Persistence must compare header.revision and increment it atomically.
    } finally { key.fill(0); }
}

export function encryptRecordV2(header: VaultHeaderV2, key: Uint8Array, recordJson: string, recordId?: string): RecordEnvelopeV2 {
    const vaultId = validateHeader(header);
    const id = recordId ? decode(recordId, 16) : randomBytes(16);
    const plaintext = utf8.encode(recordJson);
    if (plaintext.length > MAX_RECORD_BYTES) throw new Error('Record too large.');
    const wrapped = seal(key, plaintext, context('veil:v2:record:', vaultId, id));
    return { formatVersion: 2, recordId: encode(id), ...wrapped };
}

export function decryptRecordV2(header: VaultHeaderV2, key: Uint8Array, record: RecordEnvelopeV2): string {
    const vaultId = validateHeader(header);
    if (record?.formatVersion !== 2 || key.length !== 32) throw new Error('Unsupported record envelope.');
    const plaintext = open(key, record.nonce, record.ciphertext, context('veil:v2:record:', vaultId, decode(record.recordId, 16)), MAX_RECORD_BYTES);
    return new TextDecoder('utf-8', { fatal: true }).decode(plaintext);
}
