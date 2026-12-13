# Extension manual checks

Use synthetic data only. Four browser correctness checks have been reported by the owner, as recorded below; other procedures remain unreported. A separate headless KDF timing run is also recorded below. The vault-creation procedure requires the local API and database. Do not run `npm test`; automated testing is deferred.

## Preparation

From `extension/`, run `npm run typecheck` and `npm run build`. Expected: both exit successfully. This establishes compilation only, not crypto correctness.

## Popup vault creation flow

These are manual procedures; the assistant has not run the browser flow. Use an account and vault passphrase created only for this prototype. The account must not already have vault settings.

1. Start the local API and database, build the extension, and load or reload the unpacked `extension/` directory in Chromium.
2. Open the Veil popup and sign in with the synthetic account. The settings request should return `404`, the popup should say that no vault exists, and the separate vault-passphrase form should appear.
3. Enter a synthetic vault passphrase and choose **Create vault**. Expected: the popup reports creation, clears the passphrase field, and hides the creation form. The API should return `201`.
4. In the extension popup's Network panel, inspect the `POST /api/vault-settings` request body. It should contain only `kdfAlgorithm`, `kdfSaltBase64`, `kdfOpslimit`, and `kdfMemlimitBytes`; it must not contain the passphrase or derived key.
5. Close and reopen the popup, sign in again, and confirm settings retrieval returns `200` and the popup reports that settings exist. The current popup does not yet unlock an existing vault.

Relevant failure behavior: a duplicate settings response (`409`) should discard the newly derived key and reload the account's existing settings. An API/network failure should show an error and clear the passphrase field. These failure paths are documented expectations, not reported browser results.

### Owner-reported result (2026-12-14)

The owner reported that the popup flow works after being asked to verify creation and subsequent settings retrieval. Exact HTTP response and request-body captures were not included in the report.

## Isolated crypto helper checks

The popup bundle keeps the crypto helpers internal. For isolated crypto checks in the popup console, generate a separate local ESM bundle from `extension/`:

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

### Owner-reported browser correctness results (2026-12-13)

Using the temporary ESM bundle in the extension popup's console, the owner reported:

- Unicode JSON round trip: equality returned `true`.
- Key derived from a different passphrase: error thrown.
- Ciphertext with one byte modified: error thrown.
- Envelope with `formatVersion: 2`: error thrown.

Exact exception text and the browser version for this manual run were not captured. Other table entries above are documented procedures, not reported passes.

### Recorded KDF timing (2026-12-13)

The owner requested the assistant perform the benchmark. The existing helper was bundled temporarily and executed six times in isolated headless Brave 150.1.92.143 / Chromium 150.0.7871.182 on Linux x64, AMD Ryzen 5 5600H (12 logical CPUs). Real `performance.now()` timing was used; virtual time was not enabled. Each run used the same generated salt and synthetic passphrase, and the resulting key was overwritten afterward.

Initial run: **121.6 ms**. Subsequent runs: **88.1, 90.6, 104.4, 83.1, 87.4 ms** (mean **90.72 ms**, median **88.1 ms**). Settings: Argon2id v19, `m=19456` KiB, `t=2`, `p=1`, 32-byte output. Popup responsiveness and total memory use were not measured. No correctness checks were executed as part of that timing run, and no benchmark button was added to the application. These results do not freeze the format or KDF parameters.

Delete the generated `extension/crypto-check.js`, reload the extension, and close its popup and DevTools. Record which checks were actually run, their observed results, and benchmark measurements in `DevelopmentLog.md`. Never mark a documented procedure as passed without executing it.
