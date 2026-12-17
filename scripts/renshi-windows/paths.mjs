import { readFileSync, writeFileSync, renameSync } from 'node:fs';
import { join } from 'node:path';

// Upstream migration discovery imports absolute filesystem paths. Windows
// drive letters would otherwise be interpreted as URL schemes by Node.
for (const [file, name] of [
  ['dist/repositories/database.repository.js', 'filePath'],
  ['node_modules/@immich/sql-tools/dist/index.js', 'path'],
]) {
  const target = join(process.argv[2], 'server', file);
  const src = readFileSync(target, 'utf8');
  const before = 'import(' + name + ')';
  const after = 'import(renshiFileURL(' + name + ').href)';
  if (src.includes(after)) continue;
  if (src.split(before).length !== 2) throw Error('Review Windows paths in ' + file);
  const patched = "import { pathToFileURL as renshiFileURL } from 'node:url';\n" + src.replace(before, after);
  // pnpm can hardlink deployed dependencies to the content-addressed store.
  writeFileSync(target + '.renshi', patched);
  renameSync(target + '.renshi', target);
}
