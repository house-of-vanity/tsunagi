import { readFileSync, writeFileSync, renameSync } from 'node:fs';
import { join } from 'node:path';

// Upstream migration discovery imports absolute filesystem paths. Windows
// drive letters would otherwise be interpreted as URL schemes by Node.
const header = "import { pathToFileURL as renshiFileURL } from 'node:url';\n";
const patches = [
  {
    file: 'dist/repositories/database.repository.js',
    before: 'import(filePath)',
    after: 'import(renshiFileURL(filePath).href)',
  },
  {
    file: 'node_modules/@immich/sql-tools/dist/index.js',
    before: 'import(path)',
    after: 'import(renshiFileURL(path).href)',
  },
  {
    // The FUTO Backups orchestrator hands kysely's FileMigrationProvider
    // absolute paths; its `import` hook is the supported override.
    file: 'node_modules/@futo-org/backups-orchestrator-api/dist/repositories/database.repository.js',
    before: "                path: { join },\n",
    after: "                path: { join },\n                import: (filePath) => import(renshiFileURL(filePath).href),\n",
  },
];
for (const { file, before, after } of patches) {
  const target = join(process.argv[2], 'server', file);
  const src = readFileSync(target, 'utf8');
  if (src.includes(after)) continue;
  if (src.split(before).length !== 2) throw Error('Review Windows paths in ' + file);
  // pnpm can hardlink deployed dependencies to the content-addressed store.
  writeFileSync(target + '.renshi', header + src.replace(before, after));
  renameSync(target + '.renshi', target);
}
