import {
    base64ToBytes, bytesToBase64, decryptRecordEnvelope, deriveVaultKey,
    encryptRecordEnvelope, encryptVerifierEnvelope, generateVaultSalt, unlockVaultKey,
    type EncryptedRecordEnvelope,
} from "./vault-crypto";
import { fillDemoForm, probeDemoForm, readDemoForm } from "./demo-form";
import { fetchFromApi, loginFailureMessage, loginIdentityPayload, SERVER_UNAVAILABLE } from "./auth-flow";
import { SessionState, VAULT_IDLE_MS } from "./session-state";
import {
    clearVaultMemory, entryMatchesOrigin, entryOrigin, resetIdleLockTimer, runAfterConfirmation,
} from "./vault-workflow";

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
    tabs: { query(options: { active: boolean; currentWindow: boolean }): Promise<Array<{ id?: number; url?: string }>> };
    scripting: {
        executeScript(options: {
            target: { tabId: number };
            func: (...args: any[]) => unknown;
            args?: unknown[];
        }): Promise<Array<{ result?: unknown }>>;
    };
};

const API_BASE_URL = "http://localhost:8080/api";
const DEMO_URL = "http://localhost:8080/demo-login.html";
const session = new SessionState(chrome.storage.session, chrome.alarms);
const KDF_PARAMETERS = {
    kdfAlgorithm: "argon2id-v19",
    kdfOpslimit: 2,
    kdfMemlimitBytes: 19922944,
} as const;

type VaultSettings = typeof KDF_PARAMETERS & {
    kdfSaltBase64: string;
    verifierCiphertextBase64: string;
    verifierNonceBase64: string;
    verifierFormatVersion: number;
};
type VaultEntry = { url: string; username: string; password: string; notes: string };
type StoredRecord = EncryptedRecordEnvelope & { recordId: number };
type OpenRecord = { recordId: number; entry: VaultEntry };

let bearerToken: string | null = null;
let vaultKey: Uint8Array | null = null;
let vaultSettings: VaultSettings | null = null;
let settingsLoaded = false;
let openRecords: OpenRecord[] = [];
let editingId: number | null = null;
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

function status(selector: string, message: string): void {
    element<HTMLElement>(selector).textContent = message;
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
    const s = value as Record<string, unknown>;
    return s.kdfAlgorithm === KDF_PARAMETERS.kdfAlgorithm
        && typeof s.kdfSaltBase64 === "string"
        && s.kdfOpslimit === KDF_PARAMETERS.kdfOpslimit
        && s.kdfMemlimitBytes === KDF_PARAMETERS.kdfMemlimitBytes
        && typeof s.verifierCiphertextBase64 === "string"
        && typeof s.verifierNonceBase64 === "string"
        && s.verifierFormatVersion === 1;
}

function isStoredRecord(value: unknown): value is StoredRecord {
    if (typeof value !== "object" || value === null) return false;
    const r = value as Record<string, unknown>;
    return Number.isSafeInteger(r.recordId) && (r.recordId as number) > 0
        && typeof r.ciphertextBase64 === "string"
        && typeof r.nonceBase64 === "string"
        && r.formatVersion === 1;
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
    show(".vault-gate", signedIn && settingsLoaded && !unlocked);
    show(".create-vault", signedIn && settingsLoaded && !vaultSettings);
    show(".unlock-vault", signedIn && settingsLoaded && Boolean(vaultSettings) && !unlocked);
    show(".unlocked-vault", unlocked);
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
        const label = document.createElement("span");
        label.textContent = record.entry.username + " — " + record.entry.url + " ";
        const edit = document.createElement("button");
        edit.type = "button";
        edit.textContent = "Edit";
        edit.addEventListener("click", () => editRecord(record.recordId));
        const remove = document.createElement("button");
        remove.type = "button";
        remove.textContent = "Delete";
        remove.addEventListener("click", () => { void deleteRecord(record.recordId); });
        row.append(label, edit, remove);
        list.append(row);
    }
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
    openRecords = [];
    renderRecords();
    renderMatches();
    const response = await apiRequest("/records");
    if (!response.ok) throw new Error("Could not load records (HTTP " + response.status + ").");
    const data: unknown = await response.json();
    if (!vaultKey) return;
    if (!Array.isArray(data)) throw new Error("Invalid record list.");
    const decoded: OpenRecord[] = data.map((item: unknown) => {
        if (!isStoredRecord(item)) throw new Error("Invalid encrypted record.");
        const entry: unknown = JSON.parse(decryptRecordEnvelope(vaultKey!, item));
        if (!isVaultEntry(entry)) throw new Error("Invalid decrypted record.");
        entryOrigin(entry.url);
        return { recordId: item.recordId, entry };
    });
    openRecords = decoded;
    renderRecords();
    await refreshDemoContext();
}

async function loadVaultSettings(): Promise<void> {
    const response = await apiRequest("/vault-settings");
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

async function createVault(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (!bearerToken) return;
    const form = element<HTMLFormElement>(".create-vault");
    const input = element<HTMLInputElement>(".create-passphrase");
    const button = form.querySelector<HTMLButtonElement>("button[type=submit]")!;
    if (!input.value) return;
    button.disabled = true;
    let derived: Uint8Array | null = null;
    try {
        const salt = generateVaultSalt();
        derived = await deriveVaultKey(input.value, salt);
        const verifier = encryptVerifierEnvelope(derived);
        const settings: VaultSettings = {
            ...KDF_PARAMETERS,
            kdfSaltBase64: bytesToBase64(salt),
            verifierCiphertextBase64: verifier.ciphertextBase64,
            verifierNonceBase64: verifier.nonceBase64,
            verifierFormatVersion: verifier.formatVersion,
        };
        const response = await apiRequest("/vault-settings", { method: "POST", body: JSON.stringify(settings) });
        if (response.status === 409) {
            await loadVaultSettings();
            return;
        }
        if (response.status !== 201) throw new Error("Could not create vault (HTTP " + response.status + ").");
        vaultSettings = settings;
        settingsLoaded = true;
        vaultDeadline = await session.saveUnlock(bearerToken, derived, Date.now());
        vaultKey = derived;
        derived = null;
        renderVaultState();
        scheduleIdleTimer();
        status(".vault-status", "");
    } catch (error) {
        status(".vault-status", error instanceof Error ? error.message : "Could not create vault.");
    } finally {
        derived?.fill(0);
        input.value = "";
        button.disabled = false;
    }
    if (vaultKey) {
        try { await loadRecords(); }
        catch (error) { status(".records-status", error instanceof Error ? error.message : "Could not load records."); }
    }
}

async function unlockVault(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (!vaultSettings || !bearerToken) return;
    const input = element<HTMLInputElement>(".unlock-passphrase");
    const button = element<HTMLButtonElement>(".unlock-vault button[type=submit]");
    if (!input.value) return;
    button.disabled = true;
    let derived: Uint8Array | null = null;
    try {
        derived = await unlockVaultKey(input.value, base64ToBytes(vaultSettings.kdfSaltBase64), {
            ciphertextBase64: vaultSettings.verifierCiphertextBase64,
            nonceBase64: vaultSettings.verifierNonceBase64,
            formatVersion: vaultSettings.verifierFormatVersion,
        });
        vaultDeadline = await session.saveUnlock(bearerToken, derived, Date.now());
        vaultKey = derived;
        derived = null;
        renderVaultState();
        scheduleIdleTimer();
        status(".vault-status", "");
    } catch {
        status(".vault-status", "Wrong vault passphrase or damaged verifier.");
    } finally {
        derived?.fill(0);
        input.value = "";
        button.disabled = false;
    }
    if (vaultKey) {
        try { await loadRecords(); }
        catch (error) { status(".records-status", error instanceof Error ? error.message : "Could not load records."); }
    }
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
                    status(".records-status", error instanceof Error ? error.message : "Could not load records.");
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
        status(".register-status", "Account passwords do not match.");
        return;
    }
    if (new TextEncoder().encode(password).length > 72) {
        status(".register-status", "Account password must be at most 72 UTF-8 bytes.");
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
        status(".register-status", error instanceof Error ? error.message : "Could not create account.");
    } finally {
        element<HTMLInputElement>("#register-password").value = "";
        element<HTMLInputElement>("#register-confirm").value = "";
        button.disabled = false;
    }
}

function editRecord(id: number): void {
    const record = openRecords.find(item => item.recordId === id);
    if (!record) return;
    element<HTMLDetailsElement>(".editor-panel").open = true;
    editingId = id;
    element<HTMLInputElement>(".entry-url").value = record.entry.url;
    element<HTMLInputElement>(".entry-username").value = record.entry.username;
    element<HTMLInputElement>(".entry-password").value = record.entry.password;
    element<HTMLTextAreaElement>(".entry-notes").value = record.entry.notes;
    element<HTMLElement>(".editor-heading").textContent = "Edit entry";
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
    catch { status(".entry-status", "Enter a valid HTTP or HTTPS URL."); return; }
    const updating = editingId !== null;
    const button = element<HTMLButtonElement>(".entry-form button[type=submit]");
    try {
        await runAfterConfirmation(
            (updating ? "Update" : "Save") + " this synthetic entry?",
            message => window.confirm(message),
            async () => {
                button.disabled = true;
                try {
                    const envelope = encryptRecordEnvelope(vaultKey!, JSON.stringify(entry));
                    const response = await apiRequest(updating ? "/records/" + editingId : "/records", {
                        method: updating ? "PUT" : "POST", body: JSON.stringify(envelope),
                    });
                    if (response.status !== (updating ? 204 : 201)) {
                        throw new Error("Could not save entry (HTTP " + response.status + ").");
                    }
                    clearEditor();
                    await loadRecords();
                    status(".entry-status", updating ? "Updated." : "Saved.");
                } finally { button.disabled = false; }
            },
        );
    } catch (error) {
        status(".entry-status", error instanceof Error ? error.message : "Could not save entry.");
    }
}

async function deleteRecord(id: number): Promise<void> {
    if (!vaultKey) return;
    try {
        await runAfterConfirmation("Delete this synthetic entry?", message => window.confirm(message), async () => {
            const response = await apiRequest("/records/" + id, { method: "DELETE" });
            if (response.status !== 204) throw new Error("Could not delete entry.");
            if (editingId === id) clearEditor();
            await loadRecords();
            status(".entry-status", "Deleted.");
        });
    } catch (error) {
        status(".entry-status", error instanceof Error ? error.message : "Could not delete entry.");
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
        status(".demo-status", error instanceof Error ? error.message : "Could not read demo form.");
    }
}

async function fillSelectedDemo(): Promise<void> {
    if (!vaultKey) return;
    const id = Number(element<HTMLSelectElement>(".matching-record").value);
    const record = openRecords.find(item => item.recordId === id);
    try {
        const tabId = await demoTabId();
        if (!vaultKey) return;
        if (!record || tabId === null || !entryMatchesOrigin(record.entry.url, DEMO_URL)) {
            status(".demo-status", "No exact-origin entry is available.");
            return;
        }
        const [result] = await chrome.scripting.executeScript({
            target: { tabId }, func: fillDemoForm,
            args: [record.entry.username, record.entry.password],
        });
        status(".demo-status", result?.result === true ? "Filled." : "Could not fill demo form.");
    } catch { status(".demo-status", "Could not access the demo form."); }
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
    element<HTMLFormElement>(".entry-form").addEventListener("submit", event => { void saveRecord(event); });
    element<HTMLButtonElement>(".lock-vault").addEventListener("click", () => { void lockVault(); });
    element<HTMLButtonElement>(".sign-out").addEventListener("click", () => { void signOut(); });
    element<HTMLButtonElement>(".clear-editor").addEventListener("click", clearEditor);
    element<HTMLButtonElement>(".refresh-records").addEventListener("click", () => {
        void loadRecords().catch(error => status(".records-status", error instanceof Error ? error.message : "Could not load records."));
    });
    element<HTMLButtonElement>(".refresh-demo").addEventListener("click", () => { void refreshDemoContext(); });
    element<HTMLButtonElement>(".capture-demo").addEventListener("click", () => { void captureDemoForm(); });
    element<HTMLButtonElement>(".fill-demo").addEventListener("click", () => { void fillSelectedDemo(); });
    document.addEventListener("pointerdown", onUserActivity);
    document.addEventListener("keydown", onUserActivity);
    void restoreSession();
});
