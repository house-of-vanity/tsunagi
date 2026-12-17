'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const { setTimeout: delay } = require('node:timers/promises');
const { buildPlan, freePort, redisReady } = require('./launch.cjs');

async function probe(root) {
  const data = fs.mkdtempSync(path.join(os.tmpdir(), 'renshi test '));
  const jobs = [];
  try {
    const redisPort = await freePort([]);
    const mlPort = await freePort([redisPort]);
    const plan = buildPlan(root, { data }, {}, redisPort, mlPort);
    for (const name of ['queue', 'temp', 'models']) fs.mkdirSync(path.join(data, name));
    for (const spec of [plan.redis, plan.ml]) {
      const job = spawn(spec.program, spec.args, {
        cwd: spec.cwd, env: spec.env, windowsHide: true, stdio: ['pipe', 'ignore', 'inherit'],
      });
      jobs.push(job);
      job.stdin.end(spec.input);
    }
    const deadline = Date.now() + 45000;
    while (Date.now() < deadline) {
      if (jobs.some(job => job.exitCode !== null)) throw Error('A dependency stopped');
      if (await redisReady(redisPort, plan.api.env.REDIS_PASSWORD)) {
        const response = await fetch('http://127.0.0.1:' + mlPort + '/ping',
          { signal: AbortSignal.timeout(1000) }).catch(() => undefined);
        if (response?.ok) return console.log('Redis authentication and ML /ping passed');
      }
      await delay(150);
    }
    throw Error('Dependency startup deadline exceeded');
  } finally {
    await Promise.all(jobs.map(async job => {
      if (job.exitCode === null && job.kill()) await once(job, 'exit');
    }));
    fs.rmSync(data, { force: true, recursive: true, maxRetries: 3 });
  }
}
probe(path.resolve(process.argv[2])).catch(error => { console.error(error); process.exitCode = 1; });
