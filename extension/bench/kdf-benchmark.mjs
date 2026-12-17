import { argon2idAsync } from '@noble/hashes/argon2.js';
import { performance } from 'node:perf_hooks';
import os from 'node:os';

const passphrase = 'synthetic-veil-benchmark-only';
const salt = new Uint8Array(16).fill(7);
const cases = [
    { name: 'current', m: 19456, t: 2, p: 1 },
    { name: 'candidate-64MiB-p1', m: 65536, t: 3, p: 1 },
    { name: 'candidate-64MiB-p4', m: 65536, t: 3, p: 4 },
];

const results = [];
for (const item of cases) {
    const opts = { m: item.m, t: item.t, p: item.p, dkLen: 32, version: 0x13 };
    await argon2idAsync(passphrase, salt, opts); // Warm up each parameter set.
    const samplesMs = [];
    for (let i = 0; i < 5; i++) {
        const start = performance.now();
        const key = await argon2idAsync(passphrase, salt, opts);
        samplesMs.push(Math.round((performance.now() - start) * 10) / 10);
        key.fill(0);
    }
    const sorted = [...samplesMs].sort((a, b) => a - b);
    results.push({ name: item.name, mKiB: item.m, t: item.t, p: item.p, samplesMs, medianMs: sorted[2] });
}

console.log(JSON.stringify({
    runtime: process.version,
    platform: process.platform,
    cpu: os.cpus()[0]?.model,
    logicalCpus: os.cpus().length,
    results,
}, null, 2));
