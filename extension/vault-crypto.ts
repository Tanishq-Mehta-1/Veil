import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { argon2idAsync, ArgonOpts } from '@noble/hashes/argon2.js'
import { randomBytes } from '@noble/hashes/utils.js';

const VERIFIER_TEXT = "this is a verifier message";

async function deriveVaultKey(passphrase: string, salt: Uint8Array): Promise<Uint8Array> {

    if (salt.length != 16) {
        throw new Error("invalid salt length")
    }

    const option: ArgonOpts = {
        t: 2,
        p: 1,
        dkLen: 32,
        version: 0x13,
        m: 19456
    }

    const key = await argon2idAsync(passphrase, salt, option)
    return key;
}

function generateVaultSalt(): Uint8Array {
    return randomBytes(16);
}

function encryptRecord(key: Uint8Array, recordJson: string): { nonce: Uint8Array, ciphertext: Uint8Array } {

    if (key.length != 32) {
        throw new Error("invalid key length")
    }

    const nonce: Uint8Array = randomBytes(24)
    const recordBytes: Uint8Array = new TextEncoder().encode(recordJson)
    const ciphertext: Uint8Array = xchacha20poly1305(key, nonce).encrypt(recordBytes)

    return { nonce, ciphertext }
}

//   Long recordId, String ciphertextBase64, String nonceBase64, Short formatVersion, OffsetDateTime createdAt
function decryptRecord(key: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array): string {

    if (key.length != 32 || nonce.length != 24) {
        throw new Error("invalid key or nonce length")
    }

    const recordBytes: Uint8Array = xchacha20poly1305(key, nonce).decrypt(ciphertext)
    return new TextDecoder().decode(recordBytes)
}

function bytesToBase64(bytes: Uint8Array): string {
    var str = "";
    for (const byte of bytes) {
        str += String.fromCharCode(byte)
    }

    return btoa(str)
}

function base64ToBytes(str: string): Uint8Array {

    const binStr = atob(str)
    var arr = new Uint8Array(binStr.length)
    for (var i = 0; i < binStr.length; i++) {
        arr[i] = binStr.charCodeAt(i)
    }

    return arr
}

function encryptRecordEnvelope(key: Uint8Array, recordJson: string): EncryptedRecordEnvelope & {formatVersion: 1} {

    var details = encryptRecord(key, recordJson)
    return { "ciphertextBase64": bytesToBase64(details.ciphertext), "nonceBase64": bytesToBase64(details.nonce), "formatVersion": 1 };
}

function decryptRecordEnvelope(key: Uint8Array, envelope: EncryptedRecordEnvelope): string {

    if (envelope.formatVersion !== 1) {
        throw new Error("invalid format version");
    }

    return decryptRecord(key, base64ToBytes(envelope.nonceBase64), base64ToBytes(envelope.ciphertextBase64)) 
}

function encryptVerifierEnvelope(key: Uint8Array): EncryptedRecordEnvelope & {formatVersion: 1} {
    return encryptRecordEnvelope(key, VERIFIER_TEXT);
}

async function unlockVaultKey(
    passphrase: string,
    salt: Uint8Array,
    verifier: EncryptedRecordEnvelope,
): Promise<Uint8Array> {
    const key = await deriveVaultKey(passphrase, salt);
    try {
        if (decryptRecordEnvelope(key, verifier) !== VERIFIER_TEXT) {
            throw new Error("Verifier mismatch.");
        }
        return key;
    } catch (error) {
        key.fill(0);
        throw error;
    }
}


type EncryptedRecordEnvelope = {
    ciphertextBase64: string,
    nonceBase64: string,
    formatVersion: number
}


export {
    generateVaultSalt, deriveVaultKey, encryptRecord, decryptRecord,
    base64ToBytes, bytesToBase64, encryptRecordEnvelope, decryptRecordEnvelope,
    encryptVerifierEnvelope, unlockVaultKey,
}
export type {EncryptedRecordEnvelope}
