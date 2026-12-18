const { test } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const { PassThrough } = require('node:stream');
const { configuration, arm, checkPayload, buildPlan, restartDelay } = require('./launch.cjs');

const config = {
  RENSHI_DATA_DIR: path.resolve('profile with spaces'),
  RENSHI_PROFILE: 'ab'.repeat(32),
  RENSHI_AUTH_KEY: 'cd'.repeat(32),
  RENSHI_FOLDER_KEY: 'ab'.repeat(32),
  RENSHI_DEMO_SEED_DIR: path.resolve('samples'),
  IMMICH_PORT: '23456',
  DB_URL: 'postgresql://test:secret@localhost/test',
  REDIS_URL: 'ioredis://untrusted',
  NODE_OPTIONS: '--require=untrusted',
  IMMICH_ALLOW_SETUP: 'true',
  IMMICH_CONFIG_MACHINE_LEARNING_URLS: 'http://example.org',
  IMMICH_HOST: '0.0.0.0',
};
const manifest = { ref: 'v4.0.0-rc.0', commit: 'a7'.repeat(20), entry: 'launch.cjs' };

test('only the API gets the database credential and all three services bind locally', () => {
  const plan = buildPlan(__dirname, configuration(config), manifest, 43456, 43457);
  const { redis, api, ml } = plan;
  assert.equal(api.env.DB_URL, config.DB_URL);
  assert.equal(api.env.RENSHI_PROFILE, config.RENSHI_PROFILE);
  assert.equal(api.env.RENSHI_AUTH_KEY, config.RENSHI_AUTH_KEY);
  assert.equal(api.env.RENSHI_FOLDER_KEY, config.RENSHI_FOLDER_KEY);
  assert.equal(api.env.RENSHI_DEMO_SEED_DIR, config.RENSHI_DEMO_SEED_DIR);
  assert.equal(api.env.IMMICH_HOST, '127.0.0.1');
  assert.equal(api.env.IMMICH_PORT, '23456');
  assert.equal(api.env.IMMICH_ALLOW_SETUP, 'false');
  assert.equal(api.env.IMMICH_CONFIG_MACHINE_LEARNING_URLS, 'http://127.0.0.1:43457');
  assert.equal(api.env.IMMICH_SOURCE_REF, manifest.ref);
  assert.equal(api.env.REDIS_URL, undefined);
  assert.equal(api.env.NODE_OPTIONS, undefined);
  assert.equal(api.env.REDIS_HOSTNAME, '127.0.0.1');
  assert.match(redis.input, /bind 127\.0\.0\.1/);
  assert.ok(redis.input.includes(api.env.REDIS_PASSWORD));
  assert.ok(api.env.REDIS_PASSWORD.length >= 40);
  assert.equal(ml.env.MACHINE_LEARNING_CACHE_FOLDER, path.join(config.RENSHI_DATA_DIR, 'models'));
  assert.ok(ml.args.includes('127.0.0.1'));
  for (const spec of [redis, ml]) {
    assert.equal(spec.env.DB_URL, undefined);
    assert.equal(spec.env.RENSHI_AUTH_KEY, undefined);
    assert.equal(spec.env.RENSHI_FOLDER_KEY, undefined);
    assert.equal(spec.env.RENSHI_DEMO_SEED_DIR, undefined);
    assert.equal(spec.env.REDIS_PASSWORD, undefined);
    assert.ok(!spec.args.join(' ').includes(api.env.REDIS_PASSWORD));
  }
  assert.ok(!api.args.join(' ').includes('secret'));
});

test('only the optional ML worker may restart independently and retries back off', () => {
  for (const service of ['Immich', 'the local queue']) {
    assert.equal(restartDelay(service, 0), null);
  }
  assert.equal(restartDelay('machine learning', 0), 2000);
  assert.equal(restartDelay('machine learning', 2), 8000);
  assert.equal(restartDelay('machine learning', 2000), 60000);
});

test('reject incomplete profile inputs without disclosing the connection URL', () => {
  for (const invalid of [{ RENSHI_PROFILE: '' }, { RENSHI_DATA_DIR: '../x' }, { IMMICH_PORT: '0' },
      { IMMICH_PORT: '65536' }, { DB_URL: 'https://test:secret@localhost' }, { DB_URL: '' }]) {
    assert.throws(() => configuration({ ...config, ...invalid }), (error) => !error.message.includes('secret'));
  }
  assert.throws(() => checkPayload(__dirname), /incomplete/i);
});

test('the startup barrier accepts a fragmented command only once and EOF stops children', () => {
  const stream = new PassThrough();
  const events = [];
  arm(stream, true, () => events.push('start'), () => events.push('stop'));
  stream.write('sta');
  assert.deepEqual(events, []);
  stream.write('rt\nstart\n');
  assert.deepEqual(events, ['start']);
  stream.end();
  return new Promise((resolve) => stream.on('end', () => {
    assert.deepEqual(events, ['start', 'stop']);
    resolve();
  }));
});

test('an oversized or malformed start command never runs a child process', () => {
  for (const value of ['start!!!!', 'wrong\n', 'x'.repeat(2048)]) {
    const input = new PassThrough();
    let stopped = 0;
    arm(input, true, () => assert.fail('started'), () => stopped++);
    input.end(value);
    assert.equal(stopped, 1);
  }
});

test('the installer only advertises Renshi when its payload is supplied', () => {
  const text = fs.readFileSync(path.resolve(__dirname, '../../dist/windows/tsunagi.iss'), 'utf8');
  assert.match(text, /#ifdef RenshiDir\s+Name: "agent\\tray\\renshi"/);
  assert.match(text, /Source: "\{#RenshiDir\}\\\*".*Components: agent\\tray\\renshi.*recursesubdirs/);
});

test('Windows import rewrites are narrow, idempotent and preserve hardlinked sources', () => {
  const { spawnSync } = require('node:child_process');
  const tmp = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'renshi-paths-'));
  try {
    const scripts = [
      ['dist/repositories/database.repository.js', 'import(filePath)'],
      ['node_modules/@immich/sql-tools/dist/index.js', 'import(path)'],
      ['node_modules/@futo-org/backups-orchestrator-api/dist/repositories/database.repository.js',
        '                path: { join },\n                migrationFolder: folder'],
    ];
    const parse = () => spawnSync(process.execPath, [path.join(__dirname, 'paths.mjs'), tmp], { windowsHide: true });
    for (const [file, text] of scripts) {
      const dest = path.join(tmp, 'server', file);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.writeFileSync(dest, text);
      fs.linkSync(dest, dest + '.original');
    }
    assert.equal(parse().status, 0);
    assert.equal(parse().status, 0);
    for (const [file, text] of scripts) {
      const dest = path.join(tmp, 'server', file);
      assert.equal(fs.readFileSync(dest + '.original', 'utf8'), text);
      assert.match(fs.readFileSync(dest, 'utf8'), /import\(renshiFileURL\(/);
    }
    fs.writeFileSync(path.join(tmp, 'server', scripts[0][0]), 'changed upstream');
    assert.notEqual(parse().status, 0);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
