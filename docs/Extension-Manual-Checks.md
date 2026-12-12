# Extension manual checks

Use synthetic data only. These procedures have not yet been executed or reported as passing. They do not require an API session or database changes. Do not run `npm test`; automated testing is deferred.

## Preparation

From `extension/`, run `npm run typecheck` and `npm run build`. Expected: both exit successfully. This establishes compilation only, not crypto correctness.

The current popup does not expose the crypto helpers. For a temporary manual browser check, generate a separate local ESM bundle from `extension/`:

```bash
npx --no-install esbuild vault-crypto.ts --bundle --format=esm --outfile=crypto-check.js
```

Reload the unpacked extension in Chromium, open its popup, and inspect the popup to open its DevTools. In that extension popup's console, import the temporary bundle:

```js
var vc = await import(chrome.runtime.getURL('crypto-check.js'));
var salt = vc.generateVaultSalt();
var key = await vc.deriveVaultKey('synthetic-vault-passphrase-only', salt);
var recordJson = JSON.stringify({
  url: 'https://demo.example', username: 'synthetic-user',
  password: 'synthetic-password-only', notes: 'Synthetic Unicode: café 🔐'
});
var envelope = vc.encryptRecordEnvelope(key, recordJson);
```

Keep this temporary bundle out of commits. Console variables are development-only; close the popup and DevTools after checking. The application must not expose keys or plaintext through logging or persistent storage.

## Expected behavior

Run expressions individually in the same console. Successful boolean checks return `true`; rejection checks should throw rather than return plaintext or an error string.

| Check | Console expression / action | Expected result |
|---|---|---|
| Sizes | `salt.length === 16 && key.length === 32` | `true` |
| Repeat derivation | `var key2 = await vc.deriveVaultKey('synthetic-vault-passphrase-only', salt); key.every((b, i) => b === key2[i])` | `true` |
| Unicode round trip | `vc.decryptRecordEnvelope(key, envelope) === recordJson` | `true` |
| Nonce and tag | `vc.base64ToBytes(envelope.nonceBase64).length === 24 && vc.base64ToBytes(envelope.ciphertextBase64).length === new TextEncoder().encode(recordJson).length + 16` | `true` |
| Fresh nonce | `vc.encryptRecordEnvelope(key, recordJson).nonceBase64 !== envelope.nonceBase64` | `true`; each call generates a new random nonce |
| Byte-preserving Base64 | `var bytes = new Uint8Array([0, 127, 128, 255]); vc.base64ToBytes(vc.bytesToBase64(bytes)).every((b, i) => b === bytes[i])` | `true` |
| Wrong passphrase | `var wrongKey = await vc.deriveVaultKey('different-synthetic-passphrase', salt); vc.decryptRecordEnvelope(wrongKey, envelope)` | Authentication error |
| Ciphertext tampering | `var damaged = vc.base64ToBytes(envelope.ciphertextBase64); damaged[0] ^= 1; vc.decryptRecordEnvelope(key, { ...envelope, ciphertextBase64: vc.bytesToBase64(damaged) })` | Authentication error |
| Unsupported versions | Call `vc.decryptRecordEnvelope(key, { ...envelope, formatVersion: 2 })`; repeat with `0` | Version error in both cases |
| Invalid Base64 | `vc.base64ToBytes('%%%')` | Decode error |
| Invalid salt length | `await vc.deriveVaultKey('synthetic-only', new Uint8Array(8))` | Salt-length error |
| Invalid key length | `vc.encryptRecord(new Uint8Array(31), recordJson)` | Key-length error |
| Invalid nonce length | `vc.decryptRecord(key, new Uint8Array(23), vc.base64ToBytes(envelope.ciphertextBase64))` | Key/nonce-length error |

## KDF browser benchmark

Once the owner implements the development-only benchmark button, confirm that it disables during derivation, displays elapsed milliseconds, and exposes no key or passphrase in the page or logs. Record Chromium version, device, one initial duration, and at least three subsequent durations. Observe popup responsiveness. The configured Argon2 memory cost is 19 MiB; this is not a measurement of total browser memory use.

Until the button exists, timing can be observed manually in the console:

```js
var started = performance.now();
await vc.deriveVaultKey('synthetic-benchmark-passphrase', salt).then(() => undefined);
performance.now() - started;
```

Do not freeze the provisional KDF parameters solely because derivation completes. Discuss the observed timing and browser behavior with the owner first.

## Cleanup and reporting

Delete the generated `extension/crypto-check.js`, reload the extension, and close its popup and DevTools. Record which checks were actually run, their observed results, and benchmark measurements in `DevelopmentLog.md`. Never mark a documented procedure as passed without executing it.
