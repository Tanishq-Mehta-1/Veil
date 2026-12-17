const assert = require('node:assert/strict');
const { test } = require('node:test');

test('hosted build accepts one HTTPS origin and rejects unsafe origins', async () => {
    const { normalizeApiOrigin } = await import('../build-config.mjs');
    assert.equal(normalizeApiOrigin('https://api.synthetic.test', true), 'https://api.synthetic.test');
    assert.equal(normalizeApiOrigin('http://localhost:8080'), 'http://localhost:8080');
    for (const value of [
        'http://api.synthetic.test', 'https://api.synthetic.test/path',
        'https://user:pass@api.synthetic.test', 'https://api.synthetic.test?x=1',
        'javascript:alert(1)',
    ]) assert.throws(() => normalizeApiOrigin(value, true));
    assert.throws(() => normalizeApiOrigin('http://localhost:8080', true));
});
