import { bytesToBase64, deriveVaultKey, encryptRecordEnvelope, generateVaultSalt } from "./vault-crypto";

const API_BASE_URL = "http://localhost:8080/api";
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

let bearerToken: string | null = null;
let vaultKey: Uint8Array | null = null;
let vaultSettings: VaultSettings | null = null;

function setStatus(selector: string, message: string): void {
    const element = document.querySelector<HTMLElement>(selector);
    if (element) element.textContent = message;
}

function showCreateVaultForm(show: boolean): void {
    const form = document.querySelector<HTMLFormElement>(".create-vault");
    if (form) form.hidden = !show;
}

function isVaultSettings(value: unknown): value is VaultSettings {
    if (typeof value !== "object" || value === null) return false;

    const settings = value as Record<string, unknown>;
    return settings.kdfAlgorithm === KDF_PARAMETERS.kdfAlgorithm
        && typeof settings.kdfSaltBase64 === "string"
        && settings.kdfOpslimit === KDF_PARAMETERS.kdfOpslimit
        && settings.kdfMemlimitBytes === KDF_PARAMETERS.kdfMemlimitBytes
        && typeof settings.verifierCiphertextBase64 === "string"
        && typeof settings.verifierNonceBase64 === "string"
        && settings.verifierFormatVersion === 1;
}

function clearVaultKey(): void {
    vaultKey?.fill(0);
    vaultKey = null;
}

function requestSignInAgain(message: string): void {
    bearerToken = null;
    const form = document.querySelector<HTMLFormElement>(".login");
    if (form) form.hidden = false;
    setStatus(".login-status", message);
}

function initializeLogin(): void {
    const form = document.querySelector<HTMLFormElement>(".login");
    if (!form) return;

    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        showCreateVaultForm(false);
        setStatus(".login-status", "Signing in…");
        setStatus(".vault-status", "");

        const formData = new FormData(form);
        const email = formData.get("email");
        const password = formData.get("password");
        if (typeof email !== "string" || typeof password !== "string") {
            setStatus(".login-status", "Enter your account email and password.");
            return;
        }

        const submitButton = form.querySelector<HTMLButtonElement>("button[type=submit]");
        if (submitButton) submitButton.disabled = true;

        clearVaultKey();
        bearerToken = null;
        vaultSettings = null;

        try {
            const response = await fetch(`${API_BASE_URL}/auth/login`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ email, password }),
            });

            if (!response.ok) {
                setStatus(".login-status", "Sign-in failed. Check your details and try again.");
                return;
            }

            const token = (await response.text()).trim();
            if (!token) {
                setStatus(".login-status", "Sign-in failed: the API returned an empty session token.");
                return;
            }

            bearerToken = token;
            form.reset();
            form.hidden = true;
            setStatus(".login-status", "Signed in.");
            await getVaultSettings();

        } catch {
            setStatus(".login-status", "Could not reach the local API. Check that it is running.");
        } finally {
            if (submitButton) submitButton.disabled = false;
        }
    });
}

async function getVaultSettings(): Promise<void> {
    if (!bearerToken) {
        setStatus(".vault-status", "Sign in before checking vault settings.");
        return;
    }

    showCreateVaultForm(false);
    setStatus(".vault-status", "Checking vault settings…");

    try {
        const response = await fetch(`${API_BASE_URL}/vault-settings`, {
            headers: { Authorization: `Bearer ${bearerToken}` },
        });

        if (response.status === 404) {
            vaultSettings = null;
            setStatus(".vault-status", "No vault yet. Create one with a separate vault passphrase.");
            showCreateVaultForm(true);
            return;
        }

        if (response.status === 401) {
            setStatus(".vault-status", "Your API session expired. Sign in again.");
            requestSignInAgain("Your API session expired.");
            return;
        }

        if (!response.ok) {
            setStatus(".vault-status", `Could not load vault settings (HTTP ${response.status}).`);
            return;
        }

        const settings: unknown = await response.json();
        if (!isVaultSettings(settings)) {
            throw new Error("The API returned invalid vault settings.");
        }

        vaultSettings = settings;
        setStatus(".vault-status", "Vault settings found. Unlocking is the next step.");
    } catch (error) {
        const detail = error instanceof Error ? error.message : "Unknown error.";
        setStatus(".vault-status", `Could not load vault settings: ${detail}`);
    }
}

function initializeVaultCreation(): void {
    const form = document.querySelector<HTMLFormElement>(".create-vault");
    const passphraseInput = form?.querySelector<HTMLInputElement>("[name=vaultPassphrase]");

    if (!form || !passphraseInput) return;

    form.addEventListener("submit", async (event) => {
        event.preventDefault();

        if (!bearerToken) {
            setStatus(".vault-status", "Sign in before creating a vault.");
            return;
        }

        const passphrase = passphraseInput.value;
        if (!passphrase) {
            setStatus(".vault-status", "Enter a vault passphrase.");
            return;
        }

        const submitButton = form.querySelector<HTMLButtonElement>("button[type=submit]");
        if (submitButton) submitButton.disabled = true;
        setStatus(".vault-status", "Creating your vault locally…");

        let newlyDerivedKey: Uint8Array | null = null;
        try {
            const salt = generateVaultSalt();
            newlyDerivedKey = await deriveVaultKey(passphrase, salt);
            passphraseInput.value = "";
            const saltBase64 = bytesToBase64(salt);
            const verifierData = encryptRecordEnvelope(newlyDerivedKey, "this is a verifier message")

            const newVaultSettings: VaultSettings = {
                ...KDF_PARAMETERS,
                kdfSaltBase64: saltBase64,
                verifierCiphertextBase64: verifierData.ciphertextBase64,
                verifierNonceBase64: verifierData.nonceBase64,
                verifierFormatVersion: verifierData.formatVersion
            }

            const response = await fetch(`${API_BASE_URL}/vault-settings`, {
                method: "POST",
                headers: {
                    "Authorization": `Bearer ${bearerToken}`,
                    "Content-Type": "application/json",
                },
                body: JSON.stringify(newVaultSettings),
            });

            if (response.status === 409) {
                newlyDerivedKey.fill(0);
                await getVaultSettings();
                if (vaultSettings) {
                    setStatus(".vault-status", "A vault already exists for this account. Its settings were loaded.");
                }
                return;
            }

            if (response.status === 401) {
                requestSignInAgain("Your API session expired. Sign in again.");
                setStatus(".vault-status", "Your API session expired. Sign in again.");
                return;
            }

            if (response.status !== 201) {
                throw new Error(`Vault creation failed (HTTP ${response.status}).`);
            }

            clearVaultKey();
            vaultKey = newlyDerivedKey;
            newlyDerivedKey = null;

            vaultSettings = newVaultSettings;

            showCreateVaultForm(false);
            setStatus(".vault-status", "Vault created. Its key is held in memory while this popup is open.");

        } catch (error) {
            const detail = error instanceof Error ? error.message : "Unknown error.";
            setStatus(".vault-status", detail);
        } finally {
            newlyDerivedKey?.fill(0);
            passphraseInput.value = "";
            if (submitButton) submitButton.disabled = false;
        }
    });
}

document.addEventListener("DOMContentLoaded", () => {
    initializeLogin();
    initializeVaultCreation();
});
