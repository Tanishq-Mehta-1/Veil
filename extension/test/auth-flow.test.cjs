const assert = require("node:assert/strict");
const { test } = require("node:test");
const { loginIdentityPayload } = require("../node_modules/.cache/veil-test/auth-flow.cjs");

test("sign-in sends exactly one account identifier", () => {
    assert.deepEqual(loginIdentityPayload("  demo_user  ", "synthetic-password"), {
        username: "demo_user", password: "synthetic-password",
    });
    assert.deepEqual(loginIdentityPayload("  demo@example.invalid  ", "synthetic-password"), {
        email: "demo@example.invalid", password: "synthetic-password",
    });
    assert.throws(() => loginIdentityPayload("   ", "synthetic-password"), /email or username/);
});
