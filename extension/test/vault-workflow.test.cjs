const assert = require("node:assert/strict");
const { test } = require("node:test");

const {
    clearVaultMemory,
    entryMatchesOrigin,
    entryOrigin,
    resetIdleLockTimer,
    runAfterConfirmation,
} = require("../node_modules/.cache/veil-test/vault-workflow.cjs");

test("entry matching uses an exact HTTP or HTTPS origin", () => {
    const demoPage = "http://localhost:8080/demo-login.html";

    assert.equal(entryMatchesOrigin("http://localhost:8080/other-path", demoPage), true);
    assert.equal(entryMatchesOrigin("https://localhost:8080/demo-login.html", demoPage), false);
    assert.equal(entryMatchesOrigin("http://localhost:8081/demo-login.html", demoPage), false);
    assert.equal(entryMatchesOrigin("http://sub.localhost:8080/demo-login.html", demoPage), false);
    assert.throws(() => entryOrigin("file:///tmp/demo.html"), /HTTP or HTTPS/);
});

test("locking wipes the in-memory key and drops decrypted entries", () => {
    const key = new Uint8Array(32).fill(77);
    const entries = [{ username: "synthetic-user", password: "synthetic-password" }];

    const cleared = clearVaultMemory(key, entries);

    assert.equal(cleared.key, null);
    assert.deepEqual([...key], new Array(32).fill(0));
    assert.deepEqual(cleared.entries, []);
    assert.equal(entries.length, 1);
});

test("idle-lock scheduling replaces old timers and locks only after the active timer fires", () => {
    const scheduled = [];
    const cleared = [];
    let locks = 0;
    const schedule = (callback, delayMs) => {
        const timer = { callback, delayMs };
        scheduled.push(timer);
        return timer;
    };
    const cancel = timer => cleared.push(timer);

    const first = resetIdleLockTimer(null, true, 120000, schedule, cancel, () => locks++);
    const second = resetIdleLockTimer(first, true, 120000, schedule, cancel, () => locks++);

    assert.equal(cleared[0], first);
    assert.equal(second, scheduled[1]);
    assert.equal(second.delayMs, 120000);
    assert.equal(locks, 0);

    second.callback();
    assert.equal(locks, 1);
    assert.equal(resetIdleLockTimer(second, false, 120000, schedule, cancel, () => locks++), null);
    assert.equal(cleared[1], second);
});

test("save and delete actions run only after explicit confirmation", async () => {
    let ran = 0;
    const prompts = [];
    const declined = await runAfterConfirmation(
        "Save this synthetic entry?",
        message => { prompts.push(message); return false; },
        async () => { ran++; },
    );

    assert.equal(declined, false);
    assert.equal(ran, 0);

    const accepted = await runAfterConfirmation(
        "Delete this synthetic entry?",
        message => { prompts.push(message); return message.startsWith("Delete"); },
        async () => { ran++; },
    );

    assert.equal(accepted, true);
    assert.equal(ran, 1);
    assert.deepEqual(prompts, ["Save this synthetic entry?", "Delete this synthetic entry?"]);
});
