const assert = require("node:assert/strict");
const { test } = require("node:test");
const { SessionState, SESSION_KEY, VAULT_ALARM, API_TTL_MS, VAULT_IDLE_MS } =
    require("../node_modules/.cache/veil-test/session-state.cjs");

function fixture() {
    const data = new Map();
    const alarms = new Map();
    const storage = {
        async get(key) { return { [key]: data.get(key) }; },
        async set(items) { for (const [key, value] of Object.entries(items)) data.set(key, structuredClone(value)); },
        async remove(key) { data.delete(key); },
    };
    const alarmStore = {
        async create(name, info) { alarms.set(name, info.when); },
        async clear(name) { return alarms.delete(name); },
    };
    return { data, alarms, state: new SessionState(storage, alarmStore), reopen: () => new SessionState(storage, alarmStore) };
}

const start = 1_000_000;
const tokenA = "synthetic-token-a";
const tokenB = "synthetic-token-b";
const key = new Uint8Array(32).fill(23);

test("login and vault unlock survive popup recreation until their separate deadlines", async () => {
    const { state, reopen, alarms } = fixture();
    await state.saveLogin(tokenA, start);
    await state.saveUnlock(tokenA, key, start + 1000);
    const restored = await reopen().restore(start + 2000);
    assert.equal(restored.token, tokenA);
    assert.equal(restored.apiExpiresAt, start + API_TTL_MS);
    assert.deepEqual(restored.key, key);
    assert.equal(restored.vaultExpiresAt, start + 1000 + VAULT_IDLE_MS);
    assert.equal(alarms.get(VAULT_ALARM), restored.vaultExpiresAt);
});

test("vault idle deadline removes the key but retains a still-valid API sign-in", async () => {
    const { state, reopen, data, alarms } = fixture();
    await state.saveLogin(tokenA, start);
    await state.saveUnlock(tokenA, key, start);
    const restored = await reopen().restore(start + VAULT_IDLE_MS);
    assert.equal(restored.token, tokenA);
    assert.equal(restored.key, null);
    assert.equal(data.get(SESSION_KEY).vault, undefined);
    assert.equal(alarms.has(VAULT_ALARM), false);
});

test("activity extends vault idle time and a delayed alarm respects the new deadline", async () => {
    const { state, reopen, data, alarms } = fixture();
    await state.saveLogin(tokenA, start);
    await state.saveUnlock(tokenA, key, start);
    const extended = await state.touchVault(tokenA, start + 60_000);
    assert.equal(extended, start + 60_000 + VAULT_IDLE_MS);
    await reopen().expireVault(start + VAULT_IDLE_MS);
    assert.deepEqual(data.get(SESSION_KEY).vault.key, [...key]);
    assert.equal(alarms.get(VAULT_ALARM), extended);
    await reopen().expireVault(extended);
    assert.equal(data.get(SESSION_KEY).vault, undefined);
});

test("API expiry clears the token and unlocked key", async () => {
    const { state, reopen, data, alarms } = fixture();
    await state.saveLogin(tokenA, start);
    await state.saveUnlock(tokenA, key, start + 1000);
    assert.equal(await reopen().restore(start + API_TTL_MS), null);
    assert.equal(data.has(SESSION_KEY), false);
    assert.equal(alarms.has(VAULT_ALARM), false);
});

test("manual lock clears only the vault; sign-out clears everything", async () => {
    const { state, reopen, data } = fixture();
    await state.saveLogin(tokenA, start);
    await state.saveUnlock(tokenA, key, start);
    await state.clearVault();
    assert.equal((await reopen().restore(start + 1000)).token, tokenA);
    assert.equal(data.get(SESSION_KEY).vault, undefined);
    await state.clearAll();
    assert.equal(await reopen().restore(start + 1000), null);
});

test("a new account cannot inherit the previous account's key", async () => {
    const { state, reopen } = fixture();
    await state.saveLogin(tokenA, start);
    await state.saveUnlock(tokenA, key, start);
    await state.saveLogin(tokenB, start + 1000);
    assert.equal((await reopen().restore(start + 2000)).token, tokenB);
    assert.equal((await reopen().restore(start + 2000)).key, null);
    await assert.rejects(state.saveUnlock(tokenA, key, start + 2000), /expired/);
    assert.equal(await state.touchVault(tokenA, start + 2000), null);
});

test("an activity write queued before lock cannot restore the key afterward", async () => {
    const { state, data } = fixture();
    await state.saveLogin(tokenA, start);
    await state.saveUnlock(tokenA, key, start);
    const touch = state.touchVault(tokenA, start + 1000);
    const lock = state.clearVault();
    await Promise.all([touch, lock]);
    assert.equal(data.get(SESSION_KEY).vault, undefined);
});

test("failed background alarm setup does not leave a stored vault key", async () => {
    const data = new Map();
    const state = new SessionState({
        async get(name) { return { [name]: data.get(name) }; },
        async set(items) { for (const [name, value] of Object.entries(items)) data.set(name, structuredClone(value)); },
        async remove(name) { data.delete(name); },
    }, {
        async create() { throw new Error("alarm unavailable"); },
        async clear() { return true; },
    });
    await state.saveLogin(tokenA, start);
    await assert.rejects(state.saveUnlock(tokenA, key, start), /alarm unavailable/);
    assert.equal(data.get(SESSION_KEY).vault, undefined);
});
