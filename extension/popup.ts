import {
    createVaultV2, unlockWithPassphraseV2, unlockWithRecoveryV2, resetPassphraseV2,
    encryptRecordV2, decryptRecordV2, type VaultHeaderV2, type RecordEnvelopeV2,
} from "./vault-v2";
import { fillDemoForm, probeDemoForm, readDemoForm } from "./demo-form";
import { fetchFromApi, loginFailureMessage, loginIdentityPayload, SERVER_UNAVAILABLE } from "./auth-flow";
import { SessionState, VAULT_IDLE_MS } from "./session-state";
import {
    clearVaultMemory, entryMatchesOrigin, entryOrigin, resetIdleLockTimer, runAfterConfirmation,
} from "./vault-workflow";
import { API_BASE_URL, LOCAL_DEMO } from "./api-config";

declare const chrome: {
    storage: { session: {
        get(key: string): Promise<Record<string, unknown>>;
        set(items: Record<string, unknown>): Promise<void>;
        remove(key: string): Promise<void>;
    } };
    alarms: {
        create(name: string, info: { when: number }): Promise<void>;
        clear(name: string): Promise<boolean>;
    };
    tabs: {
        query(options: { active: boolean; currentWindow: boolean }): Promise<Array<{ id?: number; url?: string }>>;
    };
    windows: { create(options: { url: string; type: "popup"; width: number; height: number }): Promise<unknown> };
    runtime: { getURL(path: string): string };
    scripting: {
        executeScript(options: {
            target: { tabId: number };
            func: (...args: any[]) => unknown;
            args?: unknown[];
        }): Promise<Array<{ result?: unknown }>>;
    };
};

const DEMO_URL = "http://localhost:8080/demo-login.html";
const session = new SessionState(chrome.storage.session, chrome.alarms);
type VaultSettings = VaultHeaderV2;
type VaultEntry = { url: string; username: string; password: string; notes: string };
type StoredRecord = RecordEnvelopeV2 & { revision: number };
type OpenRecord = { recordId: string; revision: number; entry: VaultEntry };

let bearerToken: string | null = null;
let vaultKey: Uint8Array | null = null;
let vaultSettings: VaultSettings | null = null;
let settingsLoaded = false;
let openRecords: OpenRecord[] = [];
let editingId: string | null = null;
let pendingRecoveryCode: string | null = null;
let recoveryUnlockCode: string | null = null;
let activeDemoTabId: number | null = null;
let idleTimer: ReturnType<typeof setTimeout> | null = null;
let authMode: "login" | "register" = "login";
let vaultDeadline: number | null = null;
let apiDeadline: number | null = null;
let apiTimer: ReturnType<typeof setTimeout> | null = null;
let restoringSession = true;

function element<T extends HTMLElement>(selector: string): T {
    const found = document.querySelector<T>(selector);
    if (!found) throw new Error("Missing popup element: " + selector);
    return found;
}

function status(selector: string, message: string, isError = false): void {
    const target = element<HTMLElement>(selector);
    target.textContent = message;
    target.classList.toggle("is-error", Boolean(message) && isError);
}

function authError(message: string): void {
    const target = element<HTMLElement>(".login-status");
    target.textContent = message;
    target.classList.toggle("is-error", Boolean(message));
}

function show(selector: string, visible: boolean): void {
    element<HTMLElement>(selector).hidden = !visible;
}

function isVaultSettings(value: unknown): value is VaultSettings {
    if (typeof value !== "object" || value === null) return false;
    const v = value as Record<string, unknown>;
    return v.formatVersion === 2 && typeof v.vaultId === "string"
        && Number.isSafeInteger(v.revision) && typeof v.passphraseWrap === "object"
        && typeof v.recoveryWrap === "object";
}

function isStoredRecord(value: unknown): value is StoredRecord {
    if (typeof value !== "object" || value === null) return false;
    const r = value as Record<string, unknown>;
    return r.formatVersion === 2 && typeof r.recordId === "string"
        && typeof r.nonce === "string" && typeof r.ciphertext === "string"
        && Number.isSafeInteger(r.revision);
}

function isVaultEntry(value: unknown): value is VaultEntry {
    if (typeof value !== "object" || value === null) return false;
    const entry = value as Record<string, unknown>;
    return typeof entry.url === "string"
        && typeof entry.username === "string"
        && typeof entry.password === "string"
        && typeof entry.notes === "string";
}

function scheduleIdleTimer(): void {
    idleTimer = resetIdleLockTimer(
        idleTimer,
        Boolean(vaultKey),
        Math.max(0, (vaultDeadline ?? 0) - Date.now()),
        (callback, delay) => setTimeout(callback, delay),
        timer => clearTimeout(timer),
        () => { void lockVault("Vault locked after two minutes of inactivity."); },
    );
}

function onUserActivity(): void {
    if (apiDeadline !== null && Date.now() >= apiDeadline) {
        void requestSignInAgain();
        return;
    }
    if (!vaultKey || !bearerToken || vaultDeadline === null) return;
    const now = Date.now();
    if (now >= vaultDeadline) {
        void lockVault("Vault locked after two minutes of inactivity.");
        return;
    }
    vaultDeadline = now + VAULT_IDLE_MS;
    scheduleIdleTimer();
    void session.touchVault(bearerToken, now).then(deadline => {
        if (deadline === null && vaultKey) void lockVault("Vault locked after two minutes of inactivity.");
    }).catch(() => { if (vaultKey) void lockVault("Could not keep vault unlocked."); });
}

function scheduleApiTimer(): void {
    if (apiTimer !== null) clearTimeout(apiTimer);
    apiTimer = apiDeadline === null ? null : setTimeout(
        () => { void requestSignInAgain(); },
        Math.max(0, apiDeadline - Date.now()),
    );
}

function clearVaultKey(): void {
    idleTimer = resetIdleLockTimer(
        idleTimer,
        false,
        VAULT_IDLE_MS,
        (callback, delay) => setTimeout(callback, delay),
        timer => clearTimeout(timer),
        () => { void lockVault("Vault locked after two minutes of inactivity."); },
    );
    vaultDeadline = null;
    const cleared = clearVaultMemory(vaultKey, openRecords);
    vaultKey = cleared.key;
    openRecords = cleared.entries;
    pendingRecoveryCode = null;
    recoveryUnlockCode = null;
    element<HTMLElement>(".recovery-output").textContent = "";
    activeDemoTabId = null;
    clearEditor();
    renderRecords();
    renderMatches();
}

function renderVaultState(): void {
    const signedIn = Boolean(bearerToken);
    const unlocked = signedIn && Boolean(vaultKey);
    show(".auth-view", !signedIn && !restoringSession);
    show(".login", !signedIn && authMode === "login");
    show(".register", !signedIn && authMode === "register");
    show(".sign-out", signedIn);
    show(".vault-view", signedIn || restoringSession);
    show(".vault-loading", restoringSession || signedIn && !settingsLoaded);
    show(".transfer-panel", signedIn && settingsLoaded);
    show(".vault-gate", signedIn && settingsLoaded && !unlocked);
    show(".create-vault", signedIn && settingsLoaded && !vaultSettings);
    show(".unlock-vault", signedIn && settingsLoaded && Boolean(vaultSettings) && !unlocked);
    show(".recover-panel", signedIn && settingsLoaded && Boolean(vaultSettings) && !unlocked);
    show(".recovery-display", Boolean(pendingRecoveryCode));
    show(".reset-passphrase", unlocked && Boolean(recoveryUnlockCode));
    show(".unlocked-vault", unlocked);
    show(".editor-panel", unlocked);
    show(".demo-panel", unlocked && LOCAL_DEMO);
}

function switchAuthMode(mode: "login" | "register"): void {
    authMode = mode;
    authError("");
    status(".register-status", "");
    renderVaultState();
    element<HTMLInputElement>(mode === "login" ? "#login-identifier" : "#register-username").focus();
}

async function lockVault(message = ""): Promise<void> {
    clearVaultKey();
    renderVaultState();
    status(".vault-status", message);
    await session.clearVault();
}

async function requestSignInAgain(): Promise<void> {
    clearVaultKey();
    bearerToken = null;
    apiDeadline = null;
    scheduleApiTimer();
    vaultSettings = null;
    settingsLoaded = false;
    authMode = "login";
    renderVaultState();
    authError("API session expired. Sign in again.");
    status(".vault-status", "");
    await session.clearAll();
}

async function apiRequest(path: string, options: RequestInit = {}): Promise<Response> {
    if (!bearerToken) throw new Error("Sign in to the API first.");
    const headers = new Headers(options.headers);
    headers.set("Authorization", "Bearer " + bearerToken);
    if (options.body) headers.set("Content-Type", "application/json");
    const response = await fetchFromApi(API_BASE_URL + path, { ...options, headers }, fetch);
    if (response.status === 401) {
        await requestSignInAgain();
        throw new Error("API session expired. Sign in again.");
    }
    if (response.status >= 500) throw new Error(SERVER_UNAVAILABLE);
    return response;
}

function clearEditor(): void {
    const form = document.querySelector<HTMLFormElement>(".entry-form");
    form?.reset();
    editingId = null;
    const heading = document.querySelector<HTMLElement>(".editor-heading");
    if (heading) heading.textContent = "New entry";
    const panel = document.querySelector<HTMLDetailsElement>(".editor-panel");
    if (panel) panel.open = false;
    status(".entry-status", "");
}

function renderRecords(): void {
    const list = element<HTMLElement>(".record-list");
    list.replaceChildren();
    for (const record of openRecords) {
        const row = document.createElement("li");
        row.className = "record-item";
        const details = document.createElement("div");
        details.className = "record-details";
        const title = document.createElement("strong");
        title.className = "record-title";
        title.textContent = record.entry.username;
        title.title = record.entry.username;
        const url = document.createElement("span");
        url.className = "record-url";
        url.textContent = record.entry.url;
        url.title = record.entry.url;
        details.append(title, url);
        const actions = document.createElement("div");
        actions.className = "record-actions";
        const edit = document.createElement("button");
        edit.type = "button";
        edit.textContent = "Edit";
        edit.setAttribute("aria-label", "Edit entry for " + record.entry.username);
        edit.addEventListener("click", () => editRecord(record.recordId));
        const remove = document.createElement("button");
        remove.type = "button";
        remove.textContent = "Delete";
        remove.setAttribute("aria-label", "Delete entry for " + record.entry.username);
        remove.addEventListener("click", () => { void deleteRecord(record.recordId); });
        actions.append(edit, remove);
        row.append(details, actions);
        list.append(row);
    }
    element<HTMLElement>(".record-count").textContent = openRecords.length + (openRecords.length === 1 ? " entry" : " entries");
    status(".records-status", "");
    show(".empty-records", openRecords.length === 0);
}

function renderMatches(): void {
    const select = element<HTMLSelectElement>(".matching-record");
    select.replaceChildren();
    const matches = activeDemoTabId === null ? [] : openRecords.filter(
        record => entryMatchesOrigin(record.entry.url, DEMO_URL)
    );
    for (const record of matches) {
        const option = document.createElement("option");
        option.value = String(record.recordId);
        option.textContent = record.entry.username + " — " + record.entry.url;
        select.append(option);
    }
    element<HTMLButtonElement>(".fill-demo").disabled = matches.length === 0;
    status(".demo-status", "");
}

async function loadRecords(): Promise<void> {
    if (!vaultKey) return;
    const key = vaultKey;
    const settings = vaultSettings;
    if (!settings) return;
    const response = await apiRequest("/vault/records");
    if (!response.ok) throw new Error("Could not load records (HTTP " + response.status + ").");
    const data: unknown = await response.json();
    if (vaultKey !== key || vaultSettings?.vaultId !== settings.vaultId) return;
    if (!Array.isArray(data)) throw new Error("Invalid record list.");
    const decoded: OpenRecord[] = data.map((item: unknown) => {
        if (!isStoredRecord(item)) throw new Error("Invalid encrypted record.");
        const entry: unknown = JSON.parse(decryptRecordV2(settings, key, item));
        if (!isVaultEntry(entry)) throw new Error("Invalid decrypted record.");
        entryOrigin(entry.url);
        return { recordId: item.recordId, revision: item.revision, entry };
    });
    if (vaultKey !== key || vaultSettings?.vaultId !== settings.vaultId) return;
    openRecords = decoded;
    renderRecords();
    await refreshDemoContext();
}

async function loadVaultSettings(): Promise<void> {
    const response = await apiRequest("/vault");
    if (response.status === 404) {
        vaultSettings = null;
        settingsLoaded = true;
        renderVaultState();
        status(".vault-status", "");
        return;
    }
    if (!response.ok) throw new Error("Could not load settings (HTTP " + response.status + ").");
    const settings: unknown = await response.json();
    if (!isVaultSettings(settings)) throw new Error("Invalid vault settings from API.");
    vaultSettings = settings;
    settingsLoaded = true;
    renderVaultState();
    status(".vault-status", "");
}

function downloadSnapshot(snapshot: unknown, filename: string): void {
    const url = URL.createObjectURL(new Blob([JSON.stringify(snapshot)], { type: "application/json" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
}

async function exportVault(): Promise<void> {
    try {
        const response = await apiRequest("/vault/export");
        if (!response.ok) throw new Error("Could not export vault (HTTP " + response.status + ").");
        downloadSnapshot(await response.json(), "veil-encrypted-export.json");
        status(".transfer-status", "Encrypted export downloaded. Keep an unlock secret with it.");
    } catch (error) {
        status(".transfer-status", error instanceof Error ? error.message : "Could not export vault.", true);
    }
}

async function openRestore(): Promise<void> {
    try {
        await lockVault();
        await chrome.windows.create({
            url: chrome.runtime.getURL("restore.html"), type: "popup", width: 480, height: 590,
        });
    } catch (error) {
        status(".transfer-status", error instanceof Error ? error.message : "Could not open restore tab.", true);
    }
}

async function activateVault(key: Uint8Array): Promise<void> {
    if (!bearerToken) throw new Error("Sign in first.");
    vaultDeadline = await session.saveUnlock(bearerToken, key, Date.now());
    vaultKey = key;
    renderVaultState();
    scheduleIdleTimer();
    try { await loadRecords(); }
    catch (error) { status(".records-status", error instanceof Error ? error.message : "Could not load records.", true); }
}

async function createVault(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (!bearerToken) return;
    const input = element<HTMLInputElement>(".create-passphrase");
    const button = element<HTMLButtonElement>(".create-vault button[type=submit]");
    button.disabled = true;
    let created: Awaited<ReturnType<typeof createVaultV2>> | null = null;
    try {
        created = await createVaultV2(input.value);
        const response = await apiRequest("/vault", { method: "POST", body: JSON.stringify(created.header) });
        if (response.status === 409) { await loadVaultSettings(); return; }
        if (response.status !== 201) throw new Error("Could not create vault (HTTP " + response.status + ").");
        vaultSettings = created.header;
        settingsLoaded = true;
        pendingRecoveryCode = created.recoveryCode;
        element<HTMLElement>(".recovery-output").textContent = created.recoveryCode;
        await activateVault(created.key);
        created = null;
        status(".vault-status", "Save the recovery code now. It will not be shown again.");
    } catch (error) {
        status(".vault-status", error instanceof Error ? error.message : "Could not create vault.", true);
    } finally {
        created?.key.fill(0);
        input.value = "";
        button.disabled = false;
        renderVaultState();
    }
}

async function unlockVault(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (!vaultSettings || !bearerToken) return;
    const input = element<HTMLInputElement>(".unlock-passphrase");
    const button = element<HTMLButtonElement>(".unlock-vault button[type=submit]");
    button.disabled = true;
    let key: Uint8Array | null = null;
    try {
        key = await unlockWithPassphraseV2(vaultSettings, input.value);
        await activateVault(key);
        key = null;
        status(".vault-status", "");
    } catch { status(".vault-status", "Wrong vault passphrase or damaged vault header.", true); }
    finally { key?.fill(0); input.value = ""; button.disabled = false; }
}

async function recoverVault(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (!vaultSettings || !bearerToken) return;
    const input = element<HTMLInputElement>(".recovery-code");
    const code = input.value.trim();
    status(".recover-status", "");
    let key: Uint8Array | null = null;
    try {
        key = unlockWithRecoveryV2(vaultSettings, code);
        recoveryUnlockCode = code;
        await activateVault(key);
        key = null;
        status(".vault-status", "Vault unlocked with recovery code.");
    } catch { recoveryUnlockCode = null; status(".recover-status", "Invalid recovery code or damaged vault header.", true); }
    finally { key?.fill(0); input.value = ""; renderVaultState(); }
}

async function resetPassphrase(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (!vaultSettings || !recoveryUnlockCode) return;
    const first = element<HTMLInputElement>("#new-passphrase");
    const second = element<HTMLInputElement>("#confirm-passphrase");
    if (first.value !== second.value) { status(".vault-status", "Passphrases do not match.", true); return; }
    try {
        const replacement = await resetPassphraseV2(vaultSettings, recoveryUnlockCode, first.value);
        replacement.revision = vaultSettings.revision + 1;
        const response = await apiRequest("/vault?expectedRevision=" + vaultSettings.revision, {
            method: "PUT", body: JSON.stringify(replacement),
        });
        if (response.status !== 204) throw new Error(response.status === 409 ? "Vault changed. Sign in and unlock again." : "Could not replace passphrase.");
        vaultSettings = replacement;
        recoveryUnlockCode = null;
        status(".vault-status", "Vault passphrase replaced.");
    } catch (error) { status(".vault-status", error instanceof Error ? error.message : "Could not replace passphrase.", true); }
    finally { first.value = ""; second.value = ""; renderVaultState(); }
}

async function signIn(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    const form = element<HTMLFormElement>(".login");
    const button = form.querySelector<HTMLButtonElement>("button[type=submit]")!;
    const fields = new FormData(form);
    const identifier = fields.get("identifier");
    const password = fields.get("password");
    if (typeof identifier !== "string" || typeof password !== "string") return;
    button.disabled = true;
    clearVaultKey();
    bearerToken = null;
    apiDeadline = null;
    scheduleApiTimer();
    vaultSettings = null;
    settingsLoaded = false;
    authError("");
    renderVaultState();
    try {
        await session.clearAll();
        const loginStartedAt = Date.now();
        const response = await fetchFromApi(API_BASE_URL + "/auth/login", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify(loginIdentityPayload(identifier, password)),
        }, fetch);
        if (!response.ok) throw new Error(loginFailureMessage(response.status));
        const token = (await response.text()).trim();
        if (!token) throw new Error("The API returned an empty token.");
        apiDeadline = await session.saveLogin(token, loginStartedAt);
        bearerToken = token;
        scheduleApiTimer();
        form.reset();
        authError("");
        status(".vault-status", "");
        renderVaultState();
        await loadVaultSettings();
    } catch (error) {
        if (!settingsLoaded) {
            await session.clearAll();
            bearerToken = null;
            apiDeadline = null;
            scheduleApiTimer();
            vaultSettings = null;
        }
        authError(error instanceof Error ? error.message : "Could not reach the API.");
    } finally {
        button.disabled = false;
        renderVaultState();
    }
}

async function signOut(): Promise<void> {
    const token = bearerToken;
    clearVaultKey();
    bearerToken = null;
    apiDeadline = null;
    scheduleApiTimer();
    vaultSettings = null;
    settingsLoaded = false;
    authMode = "login";
    renderVaultState();
    await session.clearAll();
    if (token) {
        try {
            await fetch(API_BASE_URL + "/auth/logout", {
                method: "POST", headers: { Authorization: "Bearer " + token },
            });
        } catch { /* Local sign-out is complete even if the API is unreachable. */ }
    }
}

async function restoreSession(): Promise<void> {
    try {
        const saved = await session.restore(Date.now());
        if (!saved) return;
        bearerToken = saved.token;
        apiDeadline = saved.apiExpiresAt;
        scheduleApiTimer();
        renderVaultState();
        await loadVaultSettings();
        if (saved.key && saved.vaultExpiresAt && vaultSettings && bearerToken === saved.token) {
            if (Date.now() >= saved.vaultExpiresAt) {
                await session.clearVault();
            } else {
                vaultKey = saved.key;
                vaultDeadline = saved.vaultExpiresAt;
                scheduleIdleTimer();
                try { await loadRecords(); }
                catch (error) {
                    status(".records-status", error instanceof Error ? error.message : "Could not load records.", true);
                }
            }
        } else if (saved.key) {
            await session.clearVault();
        }
    } catch (error) {
        if (bearerToken) {
            clearVaultKey();
            bearerToken = null;
            apiDeadline = null;
            scheduleApiTimer();
            vaultSettings = null;
            settingsLoaded = false;
            authError(error instanceof Error ? error.message : "Could not restore session.");
        }
        await session.clearAll();
    } finally {
        restoringSession = false;
        renderVaultState();
    }
}

async function registerAccount(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    const form = element<HTMLFormElement>(".register");
    const button = form.querySelector<HTMLButtonElement>("button[type=submit]")!;
    const fields = new FormData(form);
    const username = String(fields.get("username") ?? "").trim();
    const email = String(fields.get("email") ?? "").trim();
    const password = String(fields.get("password") ?? "");
    const confirmation = String(fields.get("confirm") ?? "");
    if (password !== confirmation) {
        status(".register-status", "Account passwords do not match.", true);
        return;
    }
    if (new TextEncoder().encode(password).length > 72) {
        status(".register-status", "Account password must be at most 72 UTF-8 bytes.", true);
        return;
    }
    button.disabled = true;
    status(".register-status", "Creating account…");
    try {
        const response = await fetchFromApi(API_BASE_URL + "/auth/register", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username, email, password }),
        }, fetch);
        if (response.status !== 201) {
            throw new Error(response.status >= 500 ? SERVER_UNAVAILABLE : response.status === 400
                ? "Could not create account. Check details or choose another username and email."
                : "Could not create account (HTTP " + response.status + ").");
        }
        form.reset();
        switchAuthMode("login");
        element<HTMLInputElement>("#login-identifier").value = email;
        authError("");
        status(".login-status", "Account created. Sign in.");
    } catch (error) {
        status(".register-status", error instanceof Error ? error.message : "Could not create account.", true);
    } finally {
        element<HTMLInputElement>("#register-password").value = "";
        element<HTMLInputElement>("#register-confirm").value = "";
        button.disabled = false;
    }
}

function editRecord(id: string): void {
    const record = openRecords.find(item => item.recordId === id);
    if (!record) return;
    element<HTMLDetailsElement>(".editor-panel").open = true;
    editingId = id;
    element<HTMLInputElement>(".entry-url").value = record.entry.url;
    element<HTMLInputElement>(".entry-username").value = record.entry.username;
    element<HTMLInputElement>(".entry-password").value = record.entry.password;
    element<HTMLTextAreaElement>(".entry-notes").value = record.entry.notes;
    element<HTMLElement>(".editor-heading").textContent = "Edit entry";
    element<HTMLInputElement>(".entry-url").focus();
}

async function saveRecord(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (!vaultKey) return;
    const entry: VaultEntry = {
        url: element<HTMLInputElement>(".entry-url").value.trim(),
        username: element<HTMLInputElement>(".entry-username").value,
        password: element<HTMLInputElement>(".entry-password").value,
        notes: element<HTMLTextAreaElement>(".entry-notes").value,
    };
    try { entryOrigin(entry.url); }
    catch { status(".entry-status", "Enter a valid HTTP or HTTPS URL.", true); return; }
    const updating = editingId !== null;
    const button = element<HTMLButtonElement>(".entry-form button[type=submit]");
    try {
        await runAfterConfirmation(
            (updating ? "Update" : "Save") + " this synthetic entry?",
            message => window.confirm(message),
            async () => {
                button.disabled = true;
                try {
                    const existing = updating ? openRecords.find(record => record.recordId === editingId) : null;
                    if (updating && !existing) throw new Error("Entry changed. Refresh and try again.");
                    const envelope = encryptRecordV2(vaultSettings!, vaultKey!, JSON.stringify(entry), existing?.recordId);
                    const recordPath = updating
                        ? "/vault/records/" + editingId + "?vaultId=" + vaultSettings!.vaultId + "&expectedRevision=" + existing!.revision
                        : "/vault/records?vaultId=" + vaultSettings!.vaultId;
                    const response = await apiRequest(recordPath, {
                        method: updating ? "PUT" : "POST", body: JSON.stringify(envelope),
                    });
                    if (response.status !== (updating ? 204 : 201)) {
                        throw new Error("Could not save entry (HTTP " + response.status + ").");
                    }
                    clearEditor();
                    await loadVaultSettings();
                    await loadRecords();
                    status(".entry-status", updating ? "Updated." : "Saved.");
                } finally { button.disabled = false; }
            },
        );
    } catch (error) {
        status(".entry-status", error instanceof Error ? error.message : "Could not save entry.", true);
    }
}

async function deleteRecord(id: string): Promise<void> {
    if (!vaultKey) return;
    try {
        await runAfterConfirmation("Delete this synthetic entry?", message => window.confirm(message), async () => {
            const existing = openRecords.find(record => record.recordId === id);
            if (!existing) throw new Error("Entry changed. Refresh and try again.");
            const response = await apiRequest("/vault/records/" + id + "?vaultId=" + vaultSettings!.vaultId + "&expectedRevision=" + existing.revision, { method: "DELETE" });
            if (response.status !== 204) throw new Error("Could not delete entry.");
            if (editingId === id) clearEditor();
            await loadVaultSettings();
            await loadRecords();
            status(".entry-status", "Deleted.");
        });
    } catch (error) {
        status(".entry-status", error instanceof Error ? error.message : "Could not delete entry.", true);
    }
}

async function demoTabId(): Promise<number | null> {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab?.id || !tab.url) return null;
    const url = new URL(tab.url);
    if (url.origin !== new URL(DEMO_URL).origin || url.pathname !== "/demo-login.html") return null;
    const [probe] = await chrome.scripting.executeScript({ target: { tabId: tab.id }, func: probeDemoForm });
    return probe?.result === true ? tab.id : null;
}

async function refreshDemoContext(): Promise<void> {
    if (!LOCAL_DEMO) return;
    activeDemoTabId = null;
    try { activeDemoTabId = await demoTabId(); }
    catch { /* The active page may not allow extension injection. */ }
    renderMatches();
}

async function captureDemoForm(): Promise<void> {
    if (!vaultKey) return;
    try {
        const tabId = await demoTabId();
        if (!vaultKey) return;
        if (tabId === null) throw new Error("Open the local demo login page first.");
        const [result] = await chrome.scripting.executeScript({ target: { tabId }, func: readDemoForm });
        if (!vaultKey) return;
        const data = result?.result;
        if (!data || typeof data !== "object") throw new Error("Demo form unavailable.");
        const fields = data as { url?: unknown; username?: unknown; password?: unknown };
        if (typeof fields.url !== "string" || typeof fields.username !== "string" || typeof fields.password !== "string"
            || !fields.username || !fields.password) throw new Error("Enter synthetic values in both demo fields.");
        const existing = openRecords.find(record => entryOrigin(record.entry.url) === fields.url && record.entry.username === fields.username);
        element<HTMLDetailsElement>(".editor-panel").open = true;
        editingId = existing?.recordId ?? null;
        element<HTMLInputElement>(".entry-url").value = fields.url;
        element<HTMLInputElement>(".entry-username").value = fields.username;
        element<HTMLInputElement>(".entry-password").value = fields.password;
        element<HTMLTextAreaElement>(".entry-notes").value = existing?.entry.notes ?? "";
        element<HTMLElement>(".editor-heading").textContent = existing ? "Review update" : "Review new entry";
        status(".entry-status", "");
    } catch (error) {
        status(".demo-status", error instanceof Error ? error.message : "Could not read demo form.", true);
    }
}

async function fillSelectedDemo(): Promise<void> {
    if (!vaultKey) return;
    const id = element<HTMLSelectElement>(".matching-record").value;
    const record = openRecords.find(item => item.recordId === id);
    try {
        const tabId = await demoTabId();
        if (!vaultKey) return;
        if (!record || tabId === null || !entryMatchesOrigin(record.entry.url, DEMO_URL)) {
            status(".demo-status", "No exact-origin entry is available.", true);
            return;
        }
        const [result] = await chrome.scripting.executeScript({
            target: { tabId }, func: fillDemoForm,
            args: [record.entry.username, record.entry.password],
        });
        status(".demo-status", result?.result === true ? "Filled." : "Could not fill demo form.", result?.result !== true);
    } catch { status(".demo-status", "Could not access the demo form.", true); }
}

document.addEventListener("DOMContentLoaded", () => {
    renderVaultState();
    renderRecords();
    renderMatches();
    element<HTMLFormElement>(".login").addEventListener("submit", event => { void signIn(event); });
    element<HTMLFormElement>(".register").addEventListener("submit", event => { void registerAccount(event); });
    element<HTMLButtonElement>(".show-register").addEventListener("click", () => switchAuthMode("register"));
    element<HTMLButtonElement>(".show-login").addEventListener("click", () => switchAuthMode("login"));
    element<HTMLFormElement>(".create-vault").addEventListener("submit", event => { void createVault(event); });
    element<HTMLFormElement>(".unlock-vault").addEventListener("submit", event => { void unlockVault(event); });
    element<HTMLFormElement>(".recover-vault").addEventListener("submit", event => { void recoverVault(event); });
    element<HTMLFormElement>(".reset-passphrase-form").addEventListener("submit", event => { void resetPassphrase(event); });
    element<HTMLButtonElement>(".dismiss-recovery").addEventListener("click", () => { pendingRecoveryCode = null; element<HTMLElement>(".recovery-output").textContent = ""; renderVaultState(); });
    element<HTMLButtonElement>(".export-vault").addEventListener("click", () => { void exportVault(); });
    element<HTMLButtonElement>(".open-restore").addEventListener("click", () => { void openRestore(); });
    element<HTMLFormElement>(".entry-form").addEventListener("submit", event => { void saveRecord(event); });
    element<HTMLButtonElement>(".lock-vault").addEventListener("click", () => { void lockVault(); });
    element<HTMLButtonElement>(".sign-out").addEventListener("click", () => { void signOut(); });
    element<HTMLButtonElement>(".clear-editor").addEventListener("click", clearEditor);
    element<HTMLButtonElement>(".refresh-records").addEventListener("click", () => {
        void loadRecords().catch(error => status(".records-status", error instanceof Error ? error.message : "Could not load records.", true));
    });
    element<HTMLButtonElement>(".refresh-demo").addEventListener("click", () => { void refreshDemoContext(); });
    element<HTMLButtonElement>(".capture-demo").addEventListener("click", () => { void captureDemoForm(); });
    element<HTMLButtonElement>(".fill-demo").addEventListener("click", () => { void fillSelectedDemo(); });
    document.addEventListener("pointerdown", onUserActivity);
    document.addEventListener("keydown", onUserActivity);
    void restoreSession();
});
