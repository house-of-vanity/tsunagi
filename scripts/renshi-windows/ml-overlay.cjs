const fs = require('node:fs');
const path = require('node:path');
const root = process.argv[2];
replace('allocator.py', [['ctypes.CDLL(None)', 'ctypes.CDLL("ucrtbase.dll")']]);

function replace(file, changes) {
  const name = path.join(root, file);
  let body = fs.readFileSync(name, 'utf8');
  for (const [pattern, replacement] of changes) {
    const next = body.replace(pattern, replacement);
    if (next === body) throw Error('Immich ML overlay does not match ' + file);
    body = next;
  }
  fs.writeFileSync(name, body);
}

replace('config.py', [
  ['from gunicorn.arbiter import Arbiter', ''],
  ['from uvicorn.workers import UvicornWorker', ''],
  [/class CustomUvicornWorker\(UvicornWorker\):[\s\S]*$/, ''],
]);
replace('sessions/prepare.py', [
  ['import fcntl', 'from filelock import FileLock'],
  [/with spec\.model_path\.with_suffix\("\.lock"\)\.open\("w"\) as lock:\s+fcntl\.flock\(lock, fcntl\.LOCK_EX\)[^\n]*/,
    'with FileLock(str(spec.model_path.with_suffix(".lock"))):'],
]);
replace('models/base.py', [
  ['from huggingface_hub import snapshot_download', 'from ..progress import snapshot_download'],
]);
