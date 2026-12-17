const assert = require('node:assert/strict');
const { test } = require('node:test');
const {
    createVaultV2, unlockWithPassphraseV2, unlockWithRecoveryV2,
    resetPassphraseV2, encryptRecordV2, decryptRecordV2,
} = require('../node_modules/.cache/veil-test/vault-v2.cjs');

test('v2 creates independent unlock paths and authenticates synthetic records', async () => {
    const { header, recoveryCode, key } = await createVaultV2('synthetic passphrase');
    const byPassphrase = await unlockWithPassphraseV2(header, 'synthetic passphrase');
    const byRecovery = unlockWithRecoveryV2(header, recoveryCode);
    try {
        assert.deepEqual(byPassphrase, key);
        assert.deepEqual(byRecovery, key);
        assert.equal(recoveryCode.length, 43);
        const payload = JSON.stringify({ url: 'https://example.test', username: 'sample', password: 'fake-password', notes: '' });
        const first = encryptRecordV2(header, key, payload);
        const updated = encryptRecordV2(header, key, payload, first.recordId);
        assert.equal(updated.recordId, first.recordId);
        assert.notEqual(updated.nonce, first.nonce);
        assert.equal(decryptRecordV2(header, key, first), payload);
        assert.throws(() => decryptRecordV2(header, key, { ...first, recordId: encryptRecordV2(header, key, payload).recordId }));
        const changed = { ...first, ciphertext: first.ciphertext.replace(/^./, first.ciphertext[0] === 'A' ? 'B' : 'A') };
        assert.throws(() => decryptRecordV2(header, key, changed));
        const other = await createVaultV2('other synthetic passphrase');
        try { assert.throws(() => decryptRecordV2(other.header, key, first)); }
        finally { other.key.fill(0); }
    } finally { key.fill(0); byPassphrase.fill(0); byRecovery.fill(0); }
});

test('v2 rejects wrong secrets and malformed or excessive KDF parameters before derivation', async () => {
    const { header, recoveryCode, key } = await createVaultV2('synthetic passphrase');
    try {
        await assert.rejects(unlockWithPassphraseV2(header, 'wrong'));
        assert.throws(() => unlockWithRecoveryV2(header, recoveryCode.replace(/^./, recoveryCode[0] === 'A' ? 'B' : 'A')));
        await assert.rejects(unlockWithPassphraseV2({ ...header, passphraseWrap: { ...header.passphraseWrap, memoryKiB: 1048576 } }, 'synthetic passphrase'));
        assert.throws(() => unlockWithRecoveryV2({ ...header, recoveryWrap: { ...header.recoveryWrap, nonce: 'A'.repeat(32) } }, recoveryCode));
        assert.throws(() => unlockWithRecoveryV2({ ...header, formatVersion: 1 }, recoveryCode));
    } finally { key.fill(0); }
});

test('v2 passphrase reset replaces only its wrapper and preserves recovery and records', async () => {
    const { header, recoveryCode, key } = await createVaultV2('old synthetic passphrase');
    try {
        const record = encryptRecordV2(header, key, 'synthetic payload');
        const replacement = await resetPassphraseV2(header, recoveryCode, 'new synthetic passphrase');
        assert.deepEqual(replacement.recoveryWrap, header.recoveryWrap);
        assert.notDeepEqual(replacement.passphraseWrap, header.passphraseWrap);
        await assert.rejects(unlockWithPassphraseV2(replacement, 'old synthetic passphrase'));
        const unlocked = await unlockWithPassphraseV2(replacement, 'new synthetic passphrase');
        try { assert.equal(decryptRecordV2(replacement, unlocked, record), 'synthetic payload'); }
        finally { unlocked.fill(0); }
    } finally { key.fill(0); }
});
