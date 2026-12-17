import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { prepare, one, ref } from './prepare.mjs';

test('patch anchors cannot silently drift on a new Immich revision', () => {
  assert.throws(() => one('missing', 'old', 'new'), /expected once/);
  assert.throws(() => one('old old', 'old', 'new'), /expected once/);
  assert.equal(one('one old', 'old', 'new'), 'one new');
});

test('pinned Android overlay is separate, signable and uses Tsunagi for pairing', () => {
  const root = prepare(process.env.IMMICH_SOURCE, 'test');
  const read = path => readFileSync(root + '/mobile/' + path, 'utf8');
  const gradle = read('android/app/build.gradle');
  assert.match(gradle, /applicationId "cy\.hexor\.tsunagi\.renshi"/);
  assert.doesNotMatch(gradle, /applicationIdSuffix/);
  const manifest = read('android/app/src/main/AndroidManifest.xml');
  assert.match(manifest, /cy\.hexor\.tsunagi\.PLUGIN_API" android:value="1"/);
  assert.match(manifest, /android\.intent\.category\.LAUNCHER/);
  assert.doesNotMatch(manifest, /my\.immich\.app|android:scheme="immich"|oauth-callback/);
  assert.match(manifest, /android:allowBackup="false"/);
  const page = read('lib/pages/login/login.page.dart');
  assert.ok(page.includes(ref));
  const form = read('lib/widgets/forms/login/login_form.dart');
  assert.match(form, /RenshiLogin\(finishLogin: finishLogin\)/);
  assert.doesNotMatch(form, /serverEndpointController|passwordController/);
  assert.match(form, /syncLocal\(full: true\)/);
  assert.match(read('lib/pages/common/settings.page.dart'), /visibleInRenshi/);
  const backup = read('lib/domain/services/background_worker.service.dart');
  assert.match(backup, /useSequentialUpload: false/);
  assert.match(backup, /failed > 0 \|\| _cancellationToken.isCompleted/);
  const worker = read('android/app/src/main/kotlin/app/alextran/immich/background/BackgroundWorker.kt');
  assert.match(worker, /private fun complete\(success: Result\) \{\s+if \(isComplete\) return/);
  assert.match(worker, /onFailure = \{ _ -> complete\(Result.retry\(\)\) \}/);
  assert.match(worker, /if \(!activeWorker.compareAndSet\(null, this\)\) \{\s+return Futures.immediateFuture\(Result.retry\(\)\)/);
  const observer = read('android/app/src/main/kotlin/app/alextran/immich/background/MediaObserver.kt');
  assert.doesNotMatch(observer, /triggeredContentUris.isNotEmpty/);
  assert.match(observer, /enqueueBackgroundWorkerWhenConnected/);
  const album = read('lib/pages/backup/backup_album_selection.page.dart');
  assert.match(album, /mapEquals\(_initialSelection, _selectedAlbums\(/);
  assert.match(read('lib/providers/backup/backup_album.provider.dart'), /_loading \?\?=/);
});

test('preview package can coexist with release and still verifies its own host', () => {
  const root = prepare(process.env.IMMICH_SOURCE, 'test', true);
  const read = path => readFileSync(root + '/mobile/android/app/' + path, 'utf8');
  assert.match(read('build.gradle'), /applicationId "cy\.hexor\.tsunagi\.preview\.renshi"/);
  assert.match(read('src/main/AndroidManifest.xml'), /package android:name="cy\.hexor\.tsunagi\.preview"/);
  const bridge = read('src/main/kotlin/app/alextran/immich/RenshiBridge.kt');
  assert.match(bridge, /activity\.packageName\.removeSuffix\("\.renshi"\)/);
  assert.match(bridge, /checkSignatures/);
  assert.match(bridge, /startActivityForResult/);
});
