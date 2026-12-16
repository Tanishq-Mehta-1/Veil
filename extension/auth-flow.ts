export function loginIdentityPayload(identifier: string, password: string):
    { email: string; password: string } | { username: string; password: string } {
    const value = identifier.trim();
    if (!value) throw new Error("Enter an email or username.");
    return value.includes("@") ? { email: value, password } : { username: value, password };
}
