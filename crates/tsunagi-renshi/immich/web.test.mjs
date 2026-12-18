import { test } from 'node:test';
import assert from 'node:assert/strict';
import { patchSettings, patchGrid, patchViewer } from './web.mjs';

test('offline overlays reject unexpected upstream components',()=>{
  assert.throws(()=>patchGrid('changed'),/review/);
  assert.throws(()=>patchViewer('changed'),/review/);
});

test('Tsunagi uses the native settings list and preserves unrelated upstream entries', () => {
  const original = '<script lang="ts">\n</script>\n\n<SettingAccordion\n  icon={mdiCogOutline}\n  key="app-settings"\n/>\n<FutureSection />';
  const next = patchSettings(original);
  assert.match(next, /<SettingAccordion[^>]*key="tsunagi"/);
  assert.match(next, /<TsunagiSettings \/>/);
  assert.ok(next.endsWith('<FutureSection />'));
  assert.equal(patchSettings(next), next);
  assert.throws(() => patchSettings('no settings'), /review/);
  assert.throws(() => patchSettings(original + original), /review/);
});
