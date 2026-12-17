'use strict';
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const { checkPayload } = require('./launch.cjs');

const root = path.resolve(process.argv[2]);
const manifest = JSON.parse(fs.readFileSync(path.join(root, 'manifest.json'), 'utf8'));
assert.equal(manifest.entry, 'launch.cjs');
assert.ok(manifest.ref && /^[0-9a-f]{40}$/.test(manifest.commit));
checkPayload(root);
assert.match(fs.readFileSync(path.join(root, 'server/dist/controllers/auth.controller.js'), 'utf8'), /installRenshi\(AuthController/);
assert.match(fs.readFileSync(path.join(root, 'server/dist/repositories/database.repository.js'), 'utf8'), /renshiFileURL\(filePath\)/);
for (const name of ['node_modules/@immich/native-core/dist/native-core.win32-x64-msvc.node',
  'node_modules/@immich/walkrs/dist/walkrs.win32-x64-msvc.node',
  'node_modules/exiftool-vendored.exe/package.json']) {
  assert.ok(fs.existsSync(path.join(root, 'server', name)), 'Missing ' + name);
}
const pending = [root];
while (pending.length) {
  const parent = pending.pop();
  for (const entry of fs.readdirSync(parent, { withFileTypes: true })) {
    const file = path.join(parent, entry.name);
    assert.ok(!entry.isSymbolicLink(), 'Nonportable link ' + file);
    if (entry.isDirectory()) pending.push(file);
    else assert.doesNotMatch(entry.name, /^(\.env|\.npmrc)$|\.(onnx|safetensors)$/i);
  }
}
process.env.PATH = path.join(root, 'bin') + path.delimiter + process.env.PATH;
const load = require('node:module').createRequire(path.join(root, 'server', 'dist', 'main.js'));
assert.equal(typeof load('@immich/native-core').decodeImage, 'function');
assert.equal(typeof load('@immich/walkrs').walk, 'function');
load('bcrypt');
console.log('Verified Renshi', manifest.ref, manifest.commit);
