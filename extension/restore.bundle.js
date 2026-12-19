"use strict";
(() => {
  var __getOwnPropNames = Object.getOwnPropertyNames;
  var __esm = (fn, res, err) => function __init() {
    if (err) throw err[0];
    try {
      return fn && (res = (0, fn[__getOwnPropNames(fn)[0]])(fn = 0)), res;
    } catch (e) {
      throw err = [e], e;
    }
  };
  var __commonJS = (cb, mod) => function __require() {
    try {
      return mod || (0, cb[__getOwnPropNames(cb)[0]])((mod = { exports: {} }).exports, mod), mod.exports;
    } catch (e) {
      throw mod = 0, e;
    }
  };

  // session-state.ts
  function validTime(value) {
    return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
  }
  function parseSession(value) {
    if (!value || typeof value !== "object") return null;
    const record = value;
    if (typeof record.token !== "string" || !record.token || !validTime(record.apiExpiresAt)) return null;
    const session = { token: record.token, apiExpiresAt: record.apiExpiresAt };
    if (record.vault && typeof record.vault === "object") {
      const vault = record.vault;
      if (Array.isArray(vault.key) && vault.key.length === 32 && vault.key.every((byte) => Number.isInteger(byte) && byte >= 0 && byte <= 255) && validTime(vault.expiresAt)) {
        session.vault = { key: vault.key, expiresAt: vault.expiresAt };
      }
    }
    return session;
  }
  var SESSION_KEY, VAULT_ALARM, API_TTL_MS, VAULT_IDLE_MS, SessionState;
  var init_session_state = __esm({
    "session-state.ts"() {
      "use strict";
      SESSION_KEY = "veilSessionV1";
      VAULT_ALARM = "veilVaultIdle";
      API_TTL_MS = 5 * 60 * 1e3;
      VAULT_IDLE_MS = 2 * 60 * 1e3;
      SessionState = class {
        constructor(storage, alarms) {
          this.storage = storage;
          this.alarms = alarms;
        }
        storage;
        alarms;
        pending = Promise.resolve();
        enqueue(work) {
          const next = this.pending.then(work, work);
          this.pending = next.then(() => void 0, () => void 0);
          return next;
        }
        async read() {
          return parseSession((await this.storage.get(SESSION_KEY))[SESSION_KEY]);
        }
        async restore(now) {
          const record = await this.read();
          if (!record) return null;
          if (record.apiExpiresAt <= now) {
            await this.clearAll();
            return null;
          }
          if (record.vault && record.vault.expiresAt <= now) {
            delete record.vault;
            await this.storage.set({ [SESSION_KEY]: record });
            await this.alarms.clear(VAULT_ALARM);
          }
          if (record.vault) {
            try {
              await this.alarms.create(VAULT_ALARM, { when: record.vault.expiresAt });
            } catch (error) {
              delete record.vault;
              await this.storage.set({ [SESSION_KEY]: record });
              throw error;
            }
          }
          return {
            token: record.token,
            apiExpiresAt: record.apiExpiresAt,
            key: record.vault ? new Uint8Array(record.vault.key) : null,
            vaultExpiresAt: record.vault?.expiresAt ?? null
          };
        }
        async saveLogin(token, loginStartedAt) {
          await this.alarms.clear(VAULT_ALARM);
          const apiExpiresAt = loginStartedAt + API_TTL_MS;
          await this.storage.set({ [SESSION_KEY]: { token, apiExpiresAt } });
          return apiExpiresAt;
        }
        async saveUnlock(token, key, now) {
          const record = await this.read();
          if (!record || record.token !== token || record.apiExpiresAt <= now || key.length !== 32) {
            throw new Error("API session expired. Sign in again.");
          }
          const expiresAt = now + VAULT_IDLE_MS;
          record.vault = { key: Array.from(key), expiresAt };
          await this.storage.set({ [SESSION_KEY]: record });
          try {
            await this.alarms.create(VAULT_ALARM, { when: expiresAt });
          } catch (error) {
            delete record.vault;
            await this.storage.set({ [SESSION_KEY]: record });
            throw error;
          }
          return expiresAt;
        }
        async touchVault(token, activityAt) {
          return this.enqueue(() => this.touchVaultNow(token, activityAt));
        }
        async touchVaultNow(token, activityAt) {
          const record = await this.read();
          if (!record || record.token !== token || record.apiExpiresAt <= activityAt || !record.vault || record.vault.expiresAt <= activityAt) return null;
          const expiresAt = activityAt + VAULT_IDLE_MS;
          record.vault.expiresAt = expiresAt;
          await this.storage.set({ [SESSION_KEY]: record });
          await this.alarms.create(VAULT_ALARM, { when: expiresAt });
          return expiresAt;
        }
        async clearVault() {
          return this.enqueue(() => this.clearVaultNow());
        }
        async clearVaultNow() {
          const record = await this.read();
          if (record?.vault) {
            delete record.vault;
            await this.storage.set({ [SESSION_KEY]: record });
          }
          await this.alarms.clear(VAULT_ALARM);
        }
        async clearAll() {
          return this.enqueue(() => this.clearAllNow());
        }
        async clearAllNow() {
          await this.storage.remove(SESSION_KEY);
          await this.alarms.clear(VAULT_ALARM);
        }
        async expireVault(now) {
          const record = await this.read();
          if (!record?.vault) return;
          if (record.vault.expiresAt > now) {
            await this.alarms.create(VAULT_ALARM, { when: record.vault.expiresAt });
            return;
          }
          delete record.vault;
          await this.storage.set({ [SESSION_KEY]: record });
        }
      };
    }
  });

  // api-config.ts
  var API_BASE_URL;
  var init_api_config = __esm({
    "api-config.ts"() {
      "use strict";
      API_BASE_URL = "http://localhost:8080/api";
    }
  });

  // restore.ts
  var require_restore = __commonJS({
    "restore.ts"() {
      init_session_state();
      init_api_config();
      function element(selector) {
        const found = document.querySelector(selector);
        if (!found) throw new Error("Missing restore control.");
        return found;
      }
      function status(message, isError = false) {
        const target = element("#restore-status");
        target.textContent = message;
        target.classList.toggle("is-error", Boolean(message) && isError);
      }
      function isHeader(value) {
        if (!value || typeof value !== "object") return false;
        const header = value;
        return header.formatVersion === 2 && typeof header.vaultId === "string" && Number.isSafeInteger(header.revision) && typeof header.passphraseWrap === "object" && typeof header.recoveryWrap === "object";
      }
      function isRecord(value) {
        if (!value || typeof value !== "object") return false;
        const record = value;
        return record.formatVersion === 2 && typeof record.recordId === "string" && typeof record.nonce === "string" && typeof record.ciphertext === "string" && Number.isSafeInteger(record.revision);
      }
      function importSnapshot(value) {
        if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Invalid export file.");
        const source = value;
        if (source.snapshotVersion !== 1 || !isHeader(source.header) || !Array.isArray(source.records) || source.records.length > 500 || !source.records.every(isRecord)) throw new Error("Invalid export file.");
        const header = source.header;
        const pass = header.passphraseWrap;
        const recovery = header.recoveryWrap;
        return {
          snapshotVersion: 1,
          header: {
            formatVersion: 2,
            vaultId: header.vaultId,
            revision: header.revision,
            passphraseWrap: {
              algorithm: pass.algorithm,
              kdf: pass.kdf,
              memoryKiB: pass.memoryKiB,
              iterations: pass.iterations,
              parallelism: pass.parallelism,
              salt: pass.salt,
              nonce: pass.nonce,
              ciphertext: pass.ciphertext
            },
            recoveryWrap: {
              algorithm: recovery.algorithm,
              kdf: recovery.kdf,
              salt: recovery.salt,
              nonce: recovery.nonce,
              ciphertext: recovery.ciphertext
            }
          },
          records: source.records.map((record) => ({
            formatVersion: 2,
            recordId: record.recordId,
            nonce: record.nonce,
            ciphertext: record.ciphertext,
            revision: record.revision
          }))
        };
      }
      function downloadSnapshot(snapshot, filename) {
        const url = URL.createObjectURL(new Blob([JSON.stringify(snapshot)], { type: "application/json" }));
        const link = document.createElement("a");
        link.href = url;
        link.download = filename;
        document.body.append(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(url), 6e4);
      }
      async function apiRequest(path, options = {}) {
        const record = (await chrome.storage.session.get(SESSION_KEY))[SESSION_KEY];
        if (!record || typeof record !== "object") throw new Error("Sign in to Veil again.");
        const session = record;
        if (typeof session.token !== "string" || typeof session.apiExpiresAt !== "number" || session.apiExpiresAt <= Date.now()) throw new Error("API session expired. Sign in again.");
        const headers = new Headers(options.headers);
        headers.set("Authorization", "Bearer " + session.token);
        if (options.body) headers.set("Content-Type", "application/json");
        const response = await fetch(API_BASE_URL + path, { ...options, headers });
        if (response.status === 401) throw new Error("API session expired. Sign in again.");
        return response;
      }
      async function restore() {
        const file = element("#restore-file").files?.[0];
        if (!file) {
          status("Choose an encrypted backup first.", true);
          return;
        }
        if (file.size > 64 * 1024 * 1024) {
          status("Backup file is too large.", true);
          return;
        }
        const button = element("#restore-button");
        button.disabled = true;
        try {
          const imported = importSnapshot(JSON.parse(await file.text()));
          const prior = await apiRequest("/vault/export");
          let expectedRevision = 0;
          if (prior.ok) {
            const priorSnapshot = await prior.json();
            const header = priorSnapshot.header;
            if (!isHeader(header)) throw new Error("Destination vault could not be backed up.");
            expectedRevision = header.revision;
            downloadSnapshot(priorSnapshot, "veil-prior-copy-" + Date.now() + ".json");
            if (!window.confirm("Confirm the prior copy was saved and you have its passphrase or recovery code. Replace this vault?")) return;
          } else if (prior.status === 404) {
            if (!window.confirm("Restore this encrypted backup to the empty account?")) return;
          } else {
            throw new Error("Could not back up destination vault (HTTP " + prior.status + ").");
          }
          const response = await apiRequest("/vault/restore?expectedRevision=" + expectedRevision, {
            method: "POST",
            body: JSON.stringify(imported)
          });
          if (response.status !== 204) throw new Error(response.status === 409 ? "Destination vault changed. Download a new prior copy and retry." : "Restore failed (HTTP " + response.status + ").");
          await new SessionState(chrome.storage.session, chrome.alarms).clearVault();
          element("#restore-file").value = "";
          status("Vault restored. Reopen Veil and unlock it with the backup's passphrase or recovery code.");
        } catch (error) {
          status(error instanceof Error ? error.message : "Could not restore vault.", true);
        } finally {
          button.disabled = false;
        }
      }
      document.addEventListener("DOMContentLoaded", () => {
        element("#restore-button").addEventListener("click", () => {
          void restore();
        });
      });
    }
  });
  require_restore();
})();
