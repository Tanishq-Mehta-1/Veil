export function entryOrigin(url: string): string {
    const parsed = new URL(url);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        throw new Error("Use an HTTP or HTTPS URL.");
    }
    return parsed.origin;
}

export function entryMatchesOrigin(entryUrl: string, pageUrl: string): boolean {
    return entryOrigin(entryUrl) === new URL(pageUrl).origin;
}

export function clearVaultMemory<T>(key: Uint8Array | null, entries: T[]): { key: null; entries: T[] } {
    key?.fill(0);
    return { key: null, entries: [] };
}

export function resetIdleLockTimer<Timer>(
    currentTimer: Timer | null,
    unlocked: boolean,
    delayMs: number,
    schedule: (callback: () => void, delayMs: number) => Timer,
    cancel: (timer: Timer) => void,
    onIdle: () => void,
): Timer | null {
    if (currentTimer !== null) cancel(currentTimer);
    return unlocked ? schedule(onIdle, delayMs) : null;
}

export async function runAfterConfirmation(
    message: string,
    confirm: (message: string) => boolean,
    action: () => Promise<void>,
): Promise<boolean> {
    if (!confirm(message)) return false;
    await action();
    return true;
}
