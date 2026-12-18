import { copyFileSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export function patchSettings(source) {
  const marker = "  import TsunagiSettings from './TsunagiSettings.svelte';";
  const script = '<script lang="ts">';
  const anchor = '<SettingAccordion\n  icon={mdiCogOutline}\n  key="app-settings"';
  const entry = `<SettingAccordion icon={mdiDevices} key="tsunagi" title="Tsunagi" subtitle="Devices and photo library">
  <TsunagiSettings />
</SettingAccordion>`;
  if (source.split(script).length !== 2 || source.split(anchor).length !== 2 ||
      source.includes(marker) !== source.includes(entry)) {
    throw Error('Immich web settings need review for this ref');
  }
  if (source.includes(marker)) return source;
  return source.replace(script, script + '\n' + marker).replace(anchor, entry + '\n\n' + anchor);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const dir = join(resolve(process.argv[2]), 'web/src/routes/(user)/user-settings');
  const target = join(dir, 'UserSettingsList.svelte');
  const next = patchSettings(readFileSync(target, 'utf8').replaceAll('\r\n', '\n'));
  copyFileSync(new URL('./TsunagiSettings.svelte', import.meta.url), join(dir, 'TsunagiSettings.svelte'));
  writeFileSync(target, next);
}
