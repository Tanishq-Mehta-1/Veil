import { SessionState, VAULT_ALARM } from "./session-state";

declare const chrome: {
    storage: { session: {
        get(key: string): Promise<Record<string, unknown>>;
        set(items: Record<string, unknown>): Promise<void>;
        remove(key: string): Promise<void>;
    } };
    alarms: {
        create(name: string, info: { when: number }): Promise<void>;
        clear(name: string): Promise<boolean>;
        onAlarm: { addListener(listener: (alarm: { name: string }) => void): void };
    };
};

const session = new SessionState(chrome.storage.session, chrome.alarms);
chrome.alarms.onAlarm.addListener(alarm => {
    if (alarm.name === VAULT_ALARM) void session.expireVault(Date.now());
});
