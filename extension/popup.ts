import {
    base64ToBytes, bytesToBase64, decryptRecordEnvelope, deriveVaultKey,
    encryptRecordEnvelope, generateVaultSalt,
    type EncryptedRecordEnvelope,
} from "./vault-crypto";

declare const chrome: {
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
const VERIFIER_TEXT = "this is a verifier message";
const IDLE_MS = 2 * 60 * 1000;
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

function element<T extends HTMLElement>(selector: string): T {
    const found = document.querySelector<T>(selector);
    if (!found) throw new Error("Missing popup element: " + selector);
    return found;
}

function status(selector: string, message: string): void {
    element<HTMLElement>(selector).textContent = message;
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

function entryOrigin(url: string): string {
    const parsed = new URL(url);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        throw new Error("Use an HTTP or HTTPS URL.");
    }
    return parsed.origin;
}

function resetIdleTimer(): void {
    if (idleTimer) clearTimeout(idleTimer);
    if (vaultKey) idleTimer = setTimeout(() => lockVault("Vault locked after two minutes of inactivity."), IDLE_MS);
}

function clearVaultKey(): void {
    if (idleTimer) clearTimeout(idleTimer);
    idleTimer = null;
    vaultKey?.fill(0);
    vaultKey = null;
    openRecords = [];
    activeDemoTabId = null;
    clearEditor();
    renderRecords();
    renderMatches();
}

function renderVaultState(): void {
    show(".login", !bearerToken);
    show(".create-vault", Boolean(bearerToken && settingsLoaded && !vaultSettings));
    show(".unlock-vault", Boolean(bearerToken && vaultSettings && !vaultKey));
    show(".unlocked-vault", Boolean(bearerToken && vaultKey));
}

function lockVault(message = "Vault locked."): void {
    clearVaultKey();
    renderVaultState();
    status(".vault-status", message);
}

function requestSignInAgain(): void {
    clearVaultKey();
    bearerToken = null;
    vaultSettings = null;
    settingsLoaded = false;
    renderVaultState();
    status(".login-status", "API session expired. Sign in again.");
    status(".vault-status", "Vault locked.");
}

async function apiRequest(path: string, options: RequestInit = {}): Promise<Response> {
    if (!bearerToken) throw new Error("Sign in to the API first.");
    const headers = new Headers(options.headers);
    headers.set("Authorization", "Bearer " + bearerToken);
    if (options.body) headers.set("Content-Type", "application/json");
    const response = await fetch(API_BASE_URL + path, { ...options, headers });
    if (response.status === 401) {
        requestSignInAgain();
        throw new Error("API session expired. Sign in again.");
    }
    return response;
}

function clearEditor(): void {
    const form = document.querySelector<HTMLFormElement>(".entry-form");
    form?.reset();
    editingId = null;
    const heading = document.querySelector<HTMLElement>(".editor-heading");
    if (heading) heading.textContent = "Add synthetic entry";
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
    status(".records-status", openRecords.length + " synthetic entries loaded.");
}

function renderMatches(): void {
    const select = element<HTMLSelectElement>(".matching-record");
    select.replaceChildren();
    const matches = activeDemoTabId === null ? [] : openRecords.filter(
        record => entryOrigin(record.entry.url) === new URL(DEMO_URL).origin
    );
    for (const record of matches) {
        const option = document.createElement("option");
        option.value = String(record.recordId);
        option.textContent = record.entry.username + " — " + record.entry.url;
        select.append(option);
    }
    element<HTMLButtonElement>(".fill-demo").disabled = matches.length === 0;
    status(".demo-status", activeDemoTabId === null
        ? "Open the local demo login page, then reopen this popup."
        : matches.length + " exact-origin matches. Select one to fill.");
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
        status(".vault-status", "No vault yet. Create one with a separate passphrase.");
        return;
    }
    if (!response.ok) throw new Error("Could not load settings (HTTP " + response.status + ").");
    const settings: unknown = await response.json();
    if (!isVaultSettings(settings)) throw new Error("Invalid vault settings from API.");
    vaultSettings = settings;
    settingsLoaded = true;
    renderVaultState();
    status(".vault-status", "Vault found. Enter its passphrase to unlock.");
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
        status(".vault-status", "Deriving vault key…");
        const salt = generateVaultSalt();
        derived = await deriveVaultKey(input.value, salt);
        const verifier = encryptRecordEnvelope(derived, VERIFIER_TEXT);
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
        vaultKey = derived;
        derived = null;
        renderVaultState();
        resetIdleTimer();
        status(".vault-status", "Vault created and unlocked.");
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
        status(".vault-status", "Checking vault passphrase…");
        derived = await deriveVaultKey(input.value, base64ToBytes(vaultSettings.kdfSaltBase64));
        const plaintext = decryptRecordEnvelope(derived, {
            ciphertextBase64: vaultSettings.verifierCiphertextBase64,
            nonceBase64: vaultSettings.verifierNonceBase64,
            formatVersion: vaultSettings.verifierFormatVersion,
        });
        if (plaintext !== VERIFIER_TEXT) throw new Error("Verifier mismatch.");
        vaultKey = derived;
        derived = null;
        renderVaultState();
        resetIdleTimer();
        status(".vault-status", "Vault unlocked.");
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
    const email = fields.get("email");
    const password = fields.get("password");
    if (typeof email !== "string" || typeof password !== "string") return;
    button.disabled = true;
    clearVaultKey();
    bearerToken = null;
    vaultSettings = null;
    settingsLoaded = false;
    renderVaultState();
    try {
        const response = await fetch(API_BASE_URL + "/auth/login", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ email, password }),
        });
        if (!response.ok) throw new Error("Sign-in failed. Check your details.");
        const token = (await response.text()).trim();
        if (!token) throw new Error("The API returned an empty token.");
        bearerToken = token;
        form.reset();
        status(".login-status", "Signed in.");
        await loadVaultSettings();
    } catch (error) {
        if (!settingsLoaded) {
            bearerToken = null;
            vaultSettings = null;
        }
        status(".login-status", error instanceof Error ? error.message : "Could not reach the API.");
    } finally {
        button.disabled = false;
        renderVaultState();
    }
}

function editRecord(id: number): void {
    const record = openRecords.find(item => item.recordId === id);
    if (!record) return;
    editingId = id;
    element<HTMLInputElement>(".entry-url").value = record.entry.url;
    element<HTMLInputElement>(".entry-username").value = record.entry.username;
    element<HTMLInputElement>(".entry-password").value = record.entry.password;
    element<HTMLTextAreaElement>(".entry-notes").value = record.entry.notes;
    element<HTMLElement>(".editor-heading").textContent = "Edit synthetic entry";
    status(".entry-status", "Review the entry before saving.");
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
    if (!window.confirm((updating ? "Update" : "Save") + " this synthetic entry?")) return;
    const button = element<HTMLButtonElement>(".entry-form button[type=submit]");
    button.disabled = true;
    try {
        const envelope = encryptRecordEnvelope(vaultKey, JSON.stringify(entry));
        const response = await apiRequest(updating ? "/records/" + editingId : "/records", {
            method: updating ? "PUT" : "POST", body: JSON.stringify(envelope),
        });
        if (response.status !== (updating ? 204 : 201)) {
            throw new Error("Could not save entry (HTTP " + response.status + ").");
        }
        clearEditor();
        await loadRecords();
        status(".entry-status", updating ? "Entry updated." : "Entry saved.");
    } catch (error) {
        status(".entry-status", error instanceof Error ? error.message : "Could not save entry.");
    } finally { button.disabled = false; }
}

async function deleteRecord(id: number): Promise<void> {
    if (!vaultKey || !window.confirm("Delete this synthetic entry?")) return;
    try {
        const response = await apiRequest("/records/" + id, { method: "DELETE" });
        if (response.status !== 204) throw new Error("Could not delete entry.");
        if (editingId === id) clearEditor();
        await loadRecords();
        status(".entry-status", "Entry deleted.");
    } catch (error) {
        status(".entry-status", error instanceof Error ? error.message : "Could not delete entry.");
    }
}

function probeDemoForm(): boolean {
    if (location.origin !== "http://localhost:8080" || location.pathname !== "/demo-login.html") return false;
    const form = document.querySelector("#veil-demo-form");
    return Boolean(form?.querySelector<HTMLInputElement>('[name="username"]')
        && form?.querySelector<HTMLInputElement>('[name="password"]'));
}

function readDemoForm(): unknown {
    if (location.origin !== "http://localhost:8080" || location.pathname !== "/demo-login.html") return null;
    const form = document.querySelector("#veil-demo-form");
    const username = form?.querySelector<HTMLInputElement>('[name="username"]');
    const password = form?.querySelector<HTMLInputElement>('[name="password"]');
    return username && password ? { url: location.origin, username: username.value, password: password.value } : null;
}

function fillDemoForm(usernameValue: string, passwordValue: string): boolean {
    if (location.origin !== "http://localhost:8080" || location.pathname !== "/demo-login.html") return false;
    const form = document.querySelector("#veil-demo-form");
    const username = form?.querySelector<HTMLInputElement>('[name="username"]');
    const password = form?.querySelector<HTMLInputElement>('[name="password"]');
    if (!username || !password) return false;
    username.value = usernameValue;
    password.value = passwordValue;
    username.dispatchEvent(new Event("input", { bubbles: true }));
    password.dispatchEvent(new Event("input", { bubbles: true }));
    return true;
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
        editingId = existing?.recordId ?? null;
        element<HTMLInputElement>(".entry-url").value = fields.url;
        element<HTMLInputElement>(".entry-username").value = fields.username;
        element<HTMLInputElement>(".entry-password").value = fields.password;
        element<HTMLTextAreaElement>(".entry-notes").value = existing?.entry.notes ?? "";
        element<HTMLElement>(".editor-heading").textContent = existing ? "Review update" : "Review new entry";
        status(".entry-status", "Review the captured synthetic values, then choose Save.");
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
        if (!record || tabId === null || entryOrigin(record.entry.url) !== new URL(DEMO_URL).origin) {
            status(".demo-status", "No exact-origin entry is available.");
            return;
        }
        const [result] = await chrome.scripting.executeScript({
            target: { tabId }, func: fillDemoForm,
            args: [record.entry.username, record.entry.password],
        });
        status(".demo-status", result?.result === true ? "Demo form filled. It was not submitted." : "Could not fill demo form.");
    } catch { status(".demo-status", "Could not access the demo form."); }
}

document.addEventListener("DOMContentLoaded", () => {
    renderVaultState();
    renderRecords();
    renderMatches();
    element<HTMLFormElement>(".login").addEventListener("submit", event => { void signIn(event); });
    element<HTMLFormElement>(".create-vault").addEventListener("submit", event => { void createVault(event); });
    element<HTMLFormElement>(".unlock-vault").addEventListener("submit", event => { void unlockVault(event); });
    element<HTMLFormElement>(".entry-form").addEventListener("submit", event => { void saveRecord(event); });
    element<HTMLButtonElement>(".lock-vault").addEventListener("click", () => lockVault());
    element<HTMLButtonElement>(".clear-editor").addEventListener("click", clearEditor);
    element<HTMLButtonElement>(".refresh-records").addEventListener("click", () => {
        void loadRecords().catch(error => status(".records-status", error instanceof Error ? error.message : "Could not load records."));
    });
    element<HTMLButtonElement>(".refresh-demo").addEventListener("click", () => { void refreshDemoContext(); });
    element<HTMLButtonElement>(".capture-demo").addEventListener("click", () => { void captureDemoForm(); });
    element<HTMLButtonElement>(".fill-demo").addEventListener("click", () => { void fillSelectedDemo(); });
    document.addEventListener("pointerdown", resetIdleTimer);
    document.addEventListener("keydown", resetIdleTimer);
});
