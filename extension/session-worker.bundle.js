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

  // session-worker.ts
  var require_session_worker = __commonJS({
    "session-worker.ts"() {
      init_session_state();
      var session = new SessionState(chrome.storage.session, chrome.alarms);
      chrome.alarms.onAlarm.addListener((alarm) => {
        if (alarm.name === VAULT_ALARM) void session.expireVault(Date.now());
      });
    }
  });
  require_session_worker();
})();
