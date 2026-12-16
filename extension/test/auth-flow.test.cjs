const assert = require("node:assert/strict");
const { test } = require("node:test");
const { fetchFromApi, loginFailureMessage, loginIdentityPayload, SERVER_UNAVAILABLE } =
    require("../node_modules/.cache/veil-test/auth-flow.cjs");

test("sign-in sends exactly one account identifier", () => {
    assert.deepEqual(loginIdentityPayload("  demo_user  ", "synthetic-password"), {
        username: "demo_user", password: "synthetic-password",
    });
    assert.deepEqual(loginIdentityPayload("  demo@example.invalid  ", "synthetic-password"), {
        email: "demo@example.invalid", password: "synthetic-password",
    });
    assert.throws(() => loginIdentityPayload("   ", "synthetic-password"), /email or username/);
});

test("unreachable API and server errors show a backend message", async () => {
    await assert.rejects(
        fetchFromApi("http://localhost:8080/api/auth/login", { method: "POST" }, async () => {
            throw new TypeError("Failed to fetch");
        }),
        { message: SERVER_UNAVAILABLE },
    );
    assert.equal(loginFailureMessage(503), SERVER_UNAVAILABLE);
    assert.equal(loginFailureMessage(401), "Sign-in failed. Check your details.");
});
