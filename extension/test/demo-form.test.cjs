const assert = require("node:assert/strict");
const { test } = require("node:test");

const { fillDemoForm, probeDemoForm, readDemoForm } = require("../node_modules/.cache/veil-test/demo-form.cjs");

function withDemoPage(url, callback, includePassword = true) {
    const originalLocation = Object.getOwnPropertyDescriptor(globalThis, "location");
    const originalDocument = Object.getOwnPropertyDescriptor(globalThis, "document");
    const originalEvent = Object.getOwnPropertyDescriptor(globalThis, "Event");
    const dispatched = [];
    const fields = {
        username: {
            value: "synthetic-demo-user",
            dispatchEvent(event) { dispatched.push(event.type); return true; },
        },
        password: {
            value: "synthetic-demo-password",
            dispatchEvent(event) { dispatched.push(event.type); return true; },
        },
    };
    const form = {
        submitted: false,
        querySelector(selector) {
            if (selector === '[name="username"]') return fields.username;
            if (selector === '[name="password"]' && includePassword) return fields.password;
            return null;
        },
        submit() { this.submitted = true; },
    };

    Object.defineProperty(globalThis, "location", { configurable: true, value: new URL(url) });
    Object.defineProperty(globalThis, "document", {
        configurable: true,
        value: { querySelector(selector) { return selector === "#veil-demo-form" ? form : null; } },
    });
    Object.defineProperty(globalThis, "Event", {
        configurable: true,
        value: class { constructor(type, options) { this.type = type; this.options = options; } },
    });

    try {
        return callback({ fields, form, dispatched });
    } finally {
        restoreGlobal("location", originalLocation);
        restoreGlobal("document", originalDocument);
        restoreGlobal("Event", originalEvent);
    }
}

function restoreGlobal(name, descriptor) {
    if (descriptor) Object.defineProperty(globalThis, name, descriptor);
    else delete globalThis[name];
}

test("demo form helpers read and fill only the controlled demo page without submitting", () => {
    withDemoPage("http://localhost:8080/demo-login.html", ({ fields, form, dispatched }) => {
        assert.equal(probeDemoForm(), true);
        assert.deepEqual(readDemoForm(), {
            url: "http://localhost:8080",
            username: "synthetic-demo-user",
            password: "synthetic-demo-password",
        });

        assert.equal(fillDemoForm("filled-synthetic-user", "filled-synthetic-password"), true);
        assert.equal(fields.username.value, "filled-synthetic-user");
        assert.equal(fields.password.value, "filled-synthetic-password");
        assert.deepEqual(dispatched, ["input", "input"]);
        assert.equal(form.submitted, false);
    });
});

test("demo form helpers reject other origins, paths, and incomplete forms", () => {
    withDemoPage("http://localhost:8081/demo-login.html", () => {
        assert.equal(probeDemoForm(), false);
        assert.equal(readDemoForm(), null);
        assert.equal(fillDemoForm("synthetic-user", "synthetic-password"), false);
    });

    withDemoPage("http://localhost:8080/not-demo.html", () => {
        assert.equal(probeDemoForm(), false);
        assert.equal(readDemoForm(), null);
    });

    withDemoPage("http://localhost:8080/demo-login.html", () => {
        assert.equal(probeDemoForm(), false);
        assert.equal(readDemoForm(), null);
        assert.equal(fillDemoForm("synthetic-user", "synthetic-password"), false);
    }, false);
});
