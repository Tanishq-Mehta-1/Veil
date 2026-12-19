import { build } from 'esbuild';
import { copyFile, mkdir, readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { localOrigin, normalizeApiOrigin } from './build-config.mjs';

const args = process.argv.slice(2);
const hostedRequested = args.includes('--hosted');
const argument = args.find(value => value.startsWith('--api-origin='));
if (args.some(value => value !== '--hosted' && !value.startsWith('--api-origin='))
    || args.filter(value => value.startsWith('--api-origin=')).length > 1) {
    throw new Error('Use one --api-origin=https://host.example option.');
}
if (hostedRequested && !argument) throw new Error('Hosted builds require --api-origin.');
const requested = argument?.slice('--api-origin='.length) ?? localOrigin;
const origin = normalizeApiOrigin(requested, hostedRequested);
const hosted = origin !== localOrigin;
const outdir = hosted ? resolve('dist/hosted') : resolve('.');
await mkdir(outdir, { recursive: true });
await build({
    entryPoints: ['popup.ts', 'restore.ts', 'session-worker.ts'],
    bundle: true,
    outdir,
    entryNames: '[name].bundle',
    define: { __VEIL_API_ORIGIN__: JSON.stringify(origin) },
});
if (hosted) {
    for (const file of ['popup.html', 'popup.css', 'restore.html', 'restore.css', 'Veil_logo.png']) {
        await copyFile(file, resolve(outdir, file));
    }
    const manifest = JSON.parse(await readFile('manifest.json', 'utf8'));
    manifest.host_permissions = [origin + '/*'];
    await writeFile(resolve(outdir, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
}
