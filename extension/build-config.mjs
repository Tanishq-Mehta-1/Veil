export const localOrigin = 'http://localhost:8080';

export function normalizeApiOrigin(requested, hostedRequested = false) {
    if (typeof requested !== 'string') throw new Error('API origin required.');
    let url;
    try { url = new URL(requested); } catch { throw new Error('Invalid API origin.'); }
    if (url.href !== requested + (requested.endsWith('/') ? '' : '/') || url.username || url.password
        || url.search || url.hash || url.pathname !== '/'
        || (url.protocol !== 'https:' && requested !== localOrigin)) {
        throw new Error('API origin must be an HTTPS origin, or the exact local development origin.');
    }
    if (hostedRequested && url.origin === localOrigin) throw new Error('Hosted builds require an HTTPS API origin.');
    return url.origin;
}
