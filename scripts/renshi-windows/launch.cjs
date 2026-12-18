'use strict';
const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const { randomBytes } = require('node:crypto');
const { spawn } = require('node:child_process');
const { setTimeout: delay } = require('node:timers/promises');

const host = '127.0.0.1';
const payload = [
  'server/dist/controllers/sources.mjs',
  'server/dist/controllers/storage.mjs',
  'node.exe', 'server/dist/main.js', 'build/www/index.html', 'build/geodata/cities500.txt',
  'server/dist/controllers/renshi-login.mjs', 'build/plugins/immich-plugin-core/manifest.json',
  'build/plugins/immich-plugin-core/dist/plugin.wasm', 'python/python.exe',
  'python/Lib/site-packages/immich_ml/main.py', 'redis/redis-server.exe', 'bin/ffmpeg.exe', 'bin/ffprobe.exe',
];

function configuration(env) {
  const { RENSHI_DATA_DIR: data, RENSHI_PROFILE: profile, IMMICH_PORT: port, DB_URL: db } = env;
  if (!data || !path.isAbsolute(data) || !/^[a-f0-9]{64}$/i.test(profile ?? '')) {
    throw Error('A private profile directory and profile ID are required');
  }
  if (!/^[1-9][0-9]{0,4}$/.test(port ?? '') || Number(port) > 65535) throw Error('Invalid local API port');
  let url;
  try { url = new URL(db); } catch { throw Error('Invalid PostgreSQL connection'); }
  if (!['postgres:', 'postgresql:'].includes(url.protocol) || !url.hostname || url.pathname.length < 2) {
    throw Error('A dedicated PostgreSQL database is required');
  }
  const auth = env.RENSHI_AUTH_KEY;
  if (!/^[a-f0-9]{64}$/i.test(auth ?? '')) throw Error('A per-launch authorization key is required');
  const seed = env.RENSHI_DEMO_SEED_DIR;
  if (seed && !path.isAbsolute(seed)) throw Error('Expected absolute sample directory');
  return { data, port, db, profile, auth, seed, folderKey:env.RENSHI_FOLDER_KEY };
}

function checkPayload(root) {
  for (const name of payload) {
    if (!fs.statSync(path.join(root, name), { throwIfNoEntry: false })?.isFile()) {
      throw Error('Incomplete Renshi bundle, missing ' + name);
    }
  }
}

function buildPlan(root, { data, port, db, profile, auth, seed, folderKey }, manifest, redisPort, mlPort) {
  const password = randomBytes(32).toString('hex');
  const common = {
    PATH: [root, path.join(root, 'bin'), path.join(process.env.SystemRoot ?? 'C:\\Windows', 'System32')].join(path.delimiter),
    TEMP: path.join(data, 'temp'), TMP: path.join(data, 'temp'),
  };
  for (const key of ['SystemRoot', 'WINDIR', 'USERPROFILE', 'LOCALAPPDATA', 'APPDATA', 'NUMBER_OF_PROCESSORS', 'PATHEXT', 'ComSpec']) {
    if (process.env[key]) common[key] = process.env[key];
  }
  return {
    redis: {
      program: path.join(root, 'redis', 'redis-server.exe'),
      cwd: path.join(data, 'queue'),
      args: ['-'],
      input: ['bind ' + host, 'port ' + redisPort, 'protected-mode yes', 'requirepass ' + password,
        'appendonly yes', 'appendfsync everysec', 'maxmemory-policy noeviction', ''].join('\n'),
      env: common,
    },
    ml: {
      program: path.join(root, 'python', 'python.exe'),
      cwd: data,
      args: ['-I', '-B', '-m', 'uvicorn', 'immich_ml.main:app', '--host', host, '--port', String(mlPort), '--no-access-log'],
      env: {
        ...common,
        MACHINE_LEARNING_CACHE_FOLDER: path.join(data, 'models'),
        RENSHI_PROGRESS: path.join(data, 'models-progress.json'),
        HF_HOME: path.join(data, 'models', 'hub'),
        HF_HUB_DISABLE_TELEMETRY: '1',
      },
    },
    api: {
      program: path.join(root, 'node.exe'),
      cwd: path.join(root, 'server'),
      args: ['dist/main.js'],
      env: {
        ...common, NODE_ENV: 'production', IMMICH_ENV: 'production',
        RENSHI_PROFILE: profile, RENSHI_AUTH_KEY: auth,
        ...(folderKey && { RENSHI_FOLDER_KEY: folderKey }),
        ...(seed && { RENSHI_DEMO_SEED_DIR: seed }),
        IMMICH_HOST: host, IMMICH_PORT: port, IMMICH_ALLOW_SETUP: 'false',
        DB_URL: db, DB_VECTOR_EXTENSION: 'pgvector',
        REDIS_HOSTNAME: host, REDIS_PORT: String(redisPort), REDIS_PASSWORD: password,
        IMMICH_CONFIG_MACHINE_LEARNING_URLS: 'http://' + host + ':' + mlPort,
        IMMICH_CONFIG_NEW_VERSION_CHECK_ENABLED: 'false',
        IMMICH_CONFIG_BACKUP_DATABASE_ENABLED: 'false',
        IMMICH_BUILD_DATA: path.join(root, 'build'), IMMICH_MEDIA_LOCATION: path.join(data, 'library'),
        IMMICH_SOURCE_REF: manifest.ref, IMMICH_SOURCE_COMMIT: manifest.commit,
        IMMICH_BUILD: manifest.ref,
      },
    },
  };
}

function arm(input, wait, start, stop) {
  let started = !wait;
  let stopped = false;
  let prefix = '';
  const close = () => {
    if (stopped) return;
    stopped = true;
    stop();
  };
  input.on('end', close).on('error', close).on('close', close);
  input.on('data', chunk => {
    if (started || stopped) return;
    prefix += chunk.subarray(0, 6 - prefix.length).toString('utf8');
    if (!'start\n'.startsWith(prefix)) return close();
    if (prefix === 'start\n') {
      started = true;
      start();
    }
  });
  if (started) start();
}

async function freePort(exclude) {
  const server = net.createServer();
  await new Promise((resolve, reject) => server.on('error', reject).listen(0, host, resolve));
  const port = server.address().port;
  await new Promise(resolve => server.close(resolve));
  return exclude.includes(port) ? freePort(exclude) : port;
}

function redisReady(port, password) {
  return new Promise(resolve => {
    const socket = net.createConnection(port, host);
    const finish = ready => { socket.destroy(); resolve(ready); };
    socket.setTimeout(500, () => finish(false));
    socket.on('error', () => finish(false)).on('end', () => finish(false));
    socket.on('connect', () => socket.write('AUTH ' + password + '\r\n'));
    socket.once('data', data => finish(data.toString().startsWith('+OK\r\n')));
  });
}

// A model download or native inference failure must not tear down the library.
function restartDelay(name, attempts) {
  return name === 'machine learning' ? Math.min(60000, 2000 * 2 ** Math.min(5, attempts)) : null;
}

function run() {
  const children = new Set();
  let stopped = false;
  let retry;
  function stop(failure) {
    if (stopped) return;
    stopped = true;
    clearTimeout(retry);
    if (failure) {
      process.stderr.write('Renshi could not start or lost ' + failure + '\n');
      process.exitCode = 1;
    }
    process.stdin.destroy();
    for (const child of children) child.kill();
  }
  function launch(name, spec, attempts = 0) {
    if (stopped) return;
    const child = spawn(spec.program, spec.args, {
      cwd: spec.cwd, env: spec.env, windowsHide: true,
      stdio: [spec.input ? 'pipe' : 'ignore', 'ignore', 'ignore'],
    });
    children.add(child);
    const lost = (code) => {
      if (!children.delete(child) || stopped) return;
      // Persist only a fixed service label and numeric exit status, never child output.
      try {
        fs.writeFileSync(path.join(process.env.RENSHI_DATA_DIR, 'last-service-exit.json'),
          JSON.stringify({name, code: Number.isInteger(code) ? code : null, at: Date.now()}));
      } catch {}
      const wait = restartDelay(name, attempts);
      if (wait === null) return stop(name);
      try { fs.unlinkSync(spec.env.RENSHI_PROGRESS); } catch {}
      retry = setTimeout(() => launch(name, spec, attempts + 1), wait);
    };
    child.once('error', () => lost(null));
    child.once('exit', lost);
    if (spec.input) {
      child.stdin.on('error', () => stop(name));
      child.stdin.end(spec.input);
    }
  }
  async function start() {
    checkPayload(__dirname);
    const config = configuration(process.env);
    const {prepareStorage} = await import('./server/dist/controllers/storage.mjs');
    const result = await prepareStorage(config.data);
    const manifest = require('./manifest.json');
    const redis = await freePort([Number(config.port)]);
    const ml = await freePort([Number(config.port), redis]);
    if (stopped) return;
    const plan = buildPlan(__dirname, config, manifest, redis, ml);
    plan.api.env.RENSHI_MOVE_RESULT = result;
    for (const dir of ['queue', 'library', 'models', 'temp']) {
      fs.mkdirSync(path.join(config.data, dir), { recursive: true });
    }
    launch('the local queue', plan.redis);
    launch('machine learning', plan.ml);
    const deadline = Date.now() + 15000;
    while (!stopped && Date.now() < deadline) {
      if (await redisReady(redis, plan.api.env.REDIS_PASSWORD)) return launch('Immich', plan.api);
      await delay(100);
    }
    stop('the local queue');
  }
  arm(process.stdin, process.env.RENSHI_WAIT_FOR_START === '1',
    () => start().catch(() => stop('the local runtime')), () => stop());
}

if (require.main === module) run();
module.exports = { arm, buildPlan, checkPayload, configuration, redisReady, freePort, restartDelay };
