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

function insert(source,anchor,replacement) {
  if (source.split(anchor).length !== 2) throw Error('Immich thumbnail overlay needs review');
  return source.replace(anchor,()=>replacement);
}
function subscribe(source) {
  return insert(source,'<script lang="ts">',`<script lang="ts">
  import { watchSource } from '#lib/renshi-source.ts';
  let offlineSource = $state('');
  $effect(() => watchSource(asset.id, (name) => { offlineSource = name; }));`);
}

export function patchGrid(source) {
  if (source.includes('renshi-offline-label')) return source;
  source = insert(subscribe(source), "class={['absolute group-focus-visible:rounded-lg', imageClass]}",
    "class={['absolute group-focus-visible:rounded-lg transition-[filter]', imageClass, offlineSource && !mouseOver && 'blur-[2px]']}");
  return insert(source,'      {#if asset.isVideo}\n        <div class="pointer-events-none absolute size-full group-focus-visible:rounded-lg">',
    `      {#if offlineSource}
        <span data-testid="renshi-offline-label" title="Offline · {offlineSource}"
          class="pointer-events-none absolute inset-x-1 bottom-1 z-10 w-fit max-w-[95%] truncate rounded bg-black/65 px-1.5 py-0.5 text-xs text-white">
          ◌ {offlineSource}
        </span>
      {:else if asset.isVideo}
        <div class="pointer-events-none absolute size-full group-focus-visible:rounded-lg">`);
}

export function patchViewer(source) {
  if (source.includes('renshi-offline-viewer')) return source;
  return insert(subscribe(source),"{#if viewerKind === 'StackVideoViewer'}",
    `{#if offlineSource}
      <div data-testid="renshi-offline-viewer" class="flex size-full flex-col items-center justify-center gap-4 text-white">
        <img src="/api/assets/{asset.id}/thumbnail?size=preview" class="max-h-[70%] max-w-full object-contain" alt={asset.originalFileName} />
        <p class="max-w-full truncate rounded-xl bg-white/10 px-4 py-2 text-sm">Offline · Connect {offlineSource} to open the original</p>
      </div>
    {:else if viewerKind === 'StackVideoViewer'}`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const lib = join(resolve(process.argv[2]),'web/src/lib');
  for (const [file,patch] of [['assets/thumbnail/Thumbnail.svelte',patchGrid],['asset-viewer/AssetViewer.svelte',patchViewer]]) {
    const path = join(lib,'components',file);
    writeFileSync(path,patch(readFileSync(path,'utf8').replaceAll('\r\n','\n')));
  }
  copyFileSync(new URL('./renshi-source.ts',import.meta.url),join(lib,'renshi-source.ts'));
  const dir = join(resolve(process.argv[2]), 'web/src/routes/(user)/user-settings');
  const target = join(dir, 'UserSettingsList.svelte');
  const next = patchSettings(readFileSync(target, 'utf8').replaceAll('\r\n', '\n'));
  copyFileSync(new URL('./TsunagiSettings.svelte', import.meta.url), join(dir, 'TsunagiSettings.svelte'));
  writeFileSync(target, next);
}
