export function loginIdentityPayload(identifier: string, password: string):
    { email: string; password: string } | { username: string; password: string } {
    const value = identifier.trim();
    if (!value) throw new Error("Enter an email or username.");
    return value.includes("@") ? { email: value, password } : { username: value, password };
}

export const SERVER_UNAVAILABLE = "Server unavailable. Start the backend and try again.";

export async function fetchFromApi(
    url: string,
    options: RequestInit,
    fetcher: (url: string, options: RequestInit) => Promise<Response>,
): Promise<Response> {
    try {
        return await fetcher(url, options);
    } catch {
        throw new Error(SERVER_UNAVAILABLE);
    }
}

export function loginFailureMessage(status: number): string {
    return status >= 500 ? SERVER_UNAVAILABLE : "Sign-in failed. Check your details.";
}
