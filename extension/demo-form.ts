export function probeDemoForm(): boolean {
    if (location.origin !== "http://localhost:8080" || location.pathname !== "/demo-login.html") return false;
    const form = document.querySelector("#veil-demo-form");
    return Boolean(form?.querySelector<HTMLInputElement>('[name="username"]')
        && form?.querySelector<HTMLInputElement>('[name="password"]'));
}

export function readDemoForm(): unknown {
    if (location.origin !== "http://localhost:8080" || location.pathname !== "/demo-login.html") return null;
    const form = document.querySelector("#veil-demo-form");
    const username = form?.querySelector<HTMLInputElement>('[name="username"]');
    const password = form?.querySelector<HTMLInputElement>('[name="password"]');
    return username && password ? { url: location.origin, username: username.value, password: password.value } : null;
}

export function fillDemoForm(usernameValue: string, passwordValue: string): boolean {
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
