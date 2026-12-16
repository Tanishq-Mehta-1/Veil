export const SESSION_KEY = "veilSessionV1";
export const VAULT_ALARM = "veilVaultIdle";
export const API_TTL_MS = 5 * 60 * 1000;
export const VAULT_IDLE_MS = 2 * 60 * 1000;

export type SessionRecord = {
    token: string;
    apiExpiresAt: number;
    vault?: { key: number[]; expiresAt: number };
};

export type SessionStorage = {
    get(key: string): Promise<Record<string, unknown>>;
    set(items: Record<string, unknown>): Promise<void>;
    remove(key: string): Promise<void>;
};

export type AlarmStorage = {
    create(name: string, info: { when: number }): Promise<void>;
    clear(name: string): Promise<boolean>;
};

function validTime(value: unknown): value is number {
    return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

function parseSession(value: unknown): SessionRecord | null {
    if (!value || typeof value !== "object") return null;
    const record = value as Record<string, unknown>;
    if (typeof record.token !== "string" || !record.token || !validTime(record.apiExpiresAt)) return null;
    const session: SessionRecord = { token: record.token, apiExpiresAt: record.apiExpiresAt };
    if (record.vault && typeof record.vault === "object") {
        const vault = record.vault as Record<string, unknown>;
        if (Array.isArray(vault.key) && vault.key.length === 32
            && vault.key.every(byte => Number.isInteger(byte) && byte >= 0 && byte <= 255)
            && validTime(vault.expiresAt)) {
            session.vault = { key: vault.key, expiresAt: vault.expiresAt };
        }
    }
    return session;
}

export class SessionState {
    constructor(private storage: SessionStorage, private alarms: AlarmStorage) {}

    private pending: Promise<unknown> = Promise.resolve();

    private enqueue<T>(work: () => Promise<T>): Promise<T> {
        const next = this.pending.then(work, work);
        this.pending = next.then(() => undefined, () => undefined);
        return next;
    }

    private async read(): Promise<SessionRecord | null> {
        return parseSession((await this.storage.get(SESSION_KEY))[SESSION_KEY]);
    }

    async restore(now: number): Promise<{ token: string; apiExpiresAt: number; key: Uint8Array | null; vaultExpiresAt: number | null } | null> {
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
            vaultExpiresAt: record.vault?.expiresAt ?? null,
        };
    }

    async saveLogin(token: string, loginStartedAt: number): Promise<number> {
        await this.alarms.clear(VAULT_ALARM);
        const apiExpiresAt = loginStartedAt + API_TTL_MS;
        await this.storage.set({ [SESSION_KEY]: { token, apiExpiresAt } });
        return apiExpiresAt;
    }

    async saveUnlock(token: string, key: Uint8Array, now: number): Promise<number> {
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

    async touchVault(token: string, activityAt: number): Promise<number | null> {
        return this.enqueue(() => this.touchVaultNow(token, activityAt));
    }

    private async touchVaultNow(token: string, activityAt: number): Promise<number | null> {
        const record = await this.read();
        if (!record || record.token !== token || record.apiExpiresAt <= activityAt || !record.vault
            || record.vault.expiresAt <= activityAt) return null;
        const expiresAt = activityAt + VAULT_IDLE_MS;
        record.vault.expiresAt = expiresAt;
        await this.storage.set({ [SESSION_KEY]: record });
        await this.alarms.create(VAULT_ALARM, { when: expiresAt });
        return expiresAt;
    }

    async clearVault(): Promise<void> {
        return this.enqueue(() => this.clearVaultNow());
    }

    private async clearVaultNow(): Promise<void> {
        const record = await this.read();
        if (record?.vault) {
            delete record.vault;
            await this.storage.set({ [SESSION_KEY]: record });
        }
        await this.alarms.clear(VAULT_ALARM);
    }

    async clearAll(): Promise<void> {
        return this.enqueue(() => this.clearAllNow());
    }

    private async clearAllNow(): Promise<void> {
        await this.storage.remove(SESSION_KEY);
        await this.alarms.clear(VAULT_ALARM);
    }

    async expireVault(now: number): Promise<void> {
        const record = await this.read();
        if (!record?.vault) return;
        if (record.vault.expiresAt > now) {
            await this.alarms.create(VAULT_ALARM, { when: record.vault.expiresAt });
            return;
        }
        delete record.vault;
        await this.storage.set({ [SESSION_KEY]: record });
    }
}
