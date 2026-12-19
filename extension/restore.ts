import { SESSION_KEY, SessionState } from './session-state';
import type { RecordEnvelopeV2, VaultHeaderV2 } from './vault-v2';
import { API_BASE_URL } from './api-config';

declare const chrome: {
    storage: { session: {
        get(key: string): Promise<Record<string, unknown>>;
        set(items: Record<string, unknown>): Promise<void>;
        remove(key: string): Promise<void>;
    } };
    alarms: { create(name: string, info: { when: number }): Promise<void>; clear(name: string): Promise<boolean> };
};

type StoredRecord = RecordEnvelopeV2 & { revision: number };
type Snapshot = { snapshotVersion: 1; header: VaultHeaderV2; records: StoredRecord[] };

function element<T extends HTMLElement>(selector: string): T {
    const found = document.querySelector<T>(selector);
    if (!found) throw new Error('Missing restore control.');
    return found;
}

function status(message: string, isError = false): void {
    const target = element<HTMLElement>('#restore-status');
    target.textContent = message;
    target.classList.toggle('is-error', Boolean(message) && isError);
}

function isHeader(value: unknown): value is VaultHeaderV2 {
    if (!value || typeof value !== 'object') return false;
    const header = value as Record<string, unknown>;
    return header.formatVersion === 2 && typeof header.vaultId === 'string'
        && Number.isSafeInteger(header.revision) && typeof header.passphraseWrap === 'object'
        && typeof header.recoveryWrap === 'object';
}

function isRecord(value: unknown): value is StoredRecord {
    if (!value || typeof value !== 'object') return false;
    const record = value as Record<string, unknown>;
    return record.formatVersion === 2 && typeof record.recordId === 'string'
        && typeof record.nonce === 'string' && typeof record.ciphertext === 'string'
        && Number.isSafeInteger(record.revision);
}

function importSnapshot(value: unknown): Snapshot {
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Invalid export file.');
    const source = value as Record<string, unknown>;
    if (source.snapshotVersion !== 1 || !isHeader(source.header)
        || !Array.isArray(source.records) || source.records.length > 500
        || !source.records.every(isRecord)) throw new Error('Invalid export file.');
    const header = source.header;
    const pass = header.passphraseWrap;
    const recovery = header.recoveryWrap;
    return {
        snapshotVersion: 1,
        header: {
            formatVersion: 2, vaultId: header.vaultId, revision: header.revision,
            passphraseWrap: {
                algorithm: pass.algorithm, kdf: pass.kdf, memoryKiB: pass.memoryKiB,
                iterations: pass.iterations, parallelism: pass.parallelism,
                salt: pass.salt, nonce: pass.nonce, ciphertext: pass.ciphertext,
            },
            recoveryWrap: {
                algorithm: recovery.algorithm, kdf: recovery.kdf,
                salt: recovery.salt, nonce: recovery.nonce, ciphertext: recovery.ciphertext,
            },
        },
        records: source.records.map((record: StoredRecord) => ({
            formatVersion: 2, recordId: record.recordId, nonce: record.nonce,
            ciphertext: record.ciphertext, revision: record.revision,
        })),
    };
}

function downloadSnapshot(snapshot: unknown, filename: string): void {
    const url = URL.createObjectURL(new Blob([JSON.stringify(snapshot)], { type: 'application/json' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
}

async function apiRequest(path: string, options: RequestInit = {}): Promise<Response> {
    const record = (await chrome.storage.session.get(SESSION_KEY))[SESSION_KEY];
    if (!record || typeof record !== 'object') throw new Error('Sign in to Veil again.');
    const session = record as Record<string, unknown>;
    if (typeof session.token !== 'string' || typeof session.apiExpiresAt !== 'number'
        || session.apiExpiresAt <= Date.now()) throw new Error('API session expired. Sign in again.');
    const headers = new Headers(options.headers);
    headers.set('Authorization', 'Bearer ' + session.token);
    if (options.body) headers.set('Content-Type', 'application/json');
    const response = await fetch(API_BASE_URL + path, { ...options, headers });
    if (response.status === 401) throw new Error('API session expired. Sign in again.');
    return response;
}

async function restore(): Promise<void> {
    const file = element<HTMLInputElement>('#restore-file').files?.[0];
    if (!file) { status('Choose an encrypted backup first.', true); return; }
    if (file.size > 64 * 1024 * 1024) { status('Backup file is too large.', true); return; }
    const button = element<HTMLButtonElement>('#restore-button');
    button.disabled = true;
    try {
        const imported = importSnapshot(JSON.parse(await file.text()));
        const prior = await apiRequest('/vault/export');
        let expectedRevision = 0;
        if (prior.ok) {
            const priorSnapshot: unknown = await prior.json();
            const header = (priorSnapshot as { header?: unknown }).header;
            if (!isHeader(header)) throw new Error('Destination vault could not be backed up.');
            expectedRevision = header.revision;
            downloadSnapshot(priorSnapshot, 'veil-prior-copy-' + Date.now() + '.json');
            if (!window.confirm('Confirm the prior copy was saved and you have its passphrase or recovery code. Replace this vault?')) return;
        } else if (prior.status === 404) {
            if (!window.confirm('Restore this encrypted backup to the empty account?')) return;
        } else {
            throw new Error('Could not back up destination vault (HTTP ' + prior.status + ').');
        }
        const response = await apiRequest('/vault/restore?expectedRevision=' + expectedRevision, {
            method: 'POST', body: JSON.stringify(imported),
        });
        if (response.status !== 204) throw new Error(response.status === 409
            ? 'Destination vault changed. Download a new prior copy and retry.'
            : 'Restore failed (HTTP ' + response.status + ').');
        await new SessionState(chrome.storage.session, chrome.alarms).clearVault();
        element<HTMLInputElement>('#restore-file').value = '';
        status("Vault restored. Reopen Veil and unlock it with the backup's passphrase or recovery code.");
    } catch (error) {
        status(error instanceof Error ? error.message : 'Could not restore vault.', true);
    } finally { button.disabled = false; }
}

document.addEventListener('DOMContentLoaded', () => {
    element<HTMLButtonElement>('#restore-button').addEventListener('click', () => { void restore(); });
});
