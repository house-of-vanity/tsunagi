import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync, cpSync } from 'node:fs';
import { dirname, resolve, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
export const ref = 'v4.0.0-rc.0';
export const commit = 'a703878dd77033f004c065951ab13622e35190bf';

export function one(text, pattern, replacement) {
  const count = typeof pattern === 'string'
    ? text.split(pattern).length - 1
    : [...text.matchAll(new RegExp(pattern.source, 'g'))].length;
  if (count !== 1) throw Error('Immich overlay expected once, found ' + count + ': ' + pattern);
  return text.replace(pattern, () => replacement);
}

export function prepare(source = resolve(here, '../../../immich'), name = 'src', preview = false) {
  if (!['src', 'test'].includes(name)) throw Error('Unknown staging area');
  const root = join(here, 'build', name);
  const git = (...args) => execFileSync('git', ['-C', source, ...args], { encoding: 'utf8' });
  if (git('rev-parse', '--verify', ref + '^{commit}').trim() !== commit) {
    throw Error('Expected Immich ' + ref + ' at ' + commit);
  }
  mkdirSync(root, { recursive: true });
  const tar = root + '.tar';
  git('-c', 'core.autocrlf=false', 'archive', '--format=tar', '--output=' + tar, commit, 'mobile', 'native', 'open-api', 'i18n', 'LICENSE');
  execFileSync('tar', ['-xf', tar, '-C', root]);
  const mobile = join(root, 'mobile');
  const host = preview ? 'cy.hexor.tsunagi.preview' : 'cy.hexor.tsunagi';
  const change = (path, ...edits) => {
    const file = join(mobile, path);
    let text = readFileSync(file, 'utf8').replaceAll('\r\n', '\n');
    for (const [pattern, replacement] of edits) text = one(text, pattern, replacement);
    writeFileSync(file, text);
  };
  // Limit the linker option to the Android cdylib and leave the rest of the
  // pinned Rust workspace reusable across hosts and non-Android targets.
  change('../native/crates/native_core_ffi/build.rs',
    ['fn main() {', `fn main() {
    if matches!(std::env::var("CARGO_CFG_TARGET_OS").as_deref(), Ok("android")) {
        println!("cargo:rustc-link-arg-cdylib=-Wl,-z,max-page-size=16384");
    }`]);
  change('../native/native_core/hook/build.dart',
    ["  '$_crate/Cargo.toml',", "  '$_crate/Cargo.toml',\n  '$_crate/build.rs',"]);
  change('android/app/build.gradle',
    ['applicationId "app.alextran.immich"', 'applicationId "' + host + '.renshi"'],
    ['resValue "string", "app_name", "Immich"', 'resValue "string", "app_name", "Renshi"'],
    [/      applicationIdSuffix '.debug'\n/, ''],
    [/      def prNumber = [\s\S]*?\n      \}\n/, ''],
    ['buildConfigField "boolean", "PASSKEYS", "true"', 'buildConfigField "boolean", "PASSKEYS", "false"']);
  const appLabel = preview ? 'Renshi Preview' : 'Renshi';
  change('android/app/src/debug/AndroidManifest.xml',
    ['android:label="Immich-Debug"', `android:label="${appLabel}"`]);
  const manifest = 'android/app/src/main/AndroidManifest.xml';
  change(manifest,
    ['  <queries>', '  <queries>\n    <package android:name="' + host + '" />'],
    ['android:usesCleartextTraffic="true"', 'android:usesCleartextTraffic="false"'],
    ['    <profileable android:shell="true" />', '    <meta-data android:name="cy.hexor.tsunagi.PLUGIN_API" android:value="1" />'],
    [/      <!-- immich:\/\/ URL scheme handling -->[\s\S]*?android:pathPrefix="\/oauth-callback" \/>[\s\S]*?<\/activity>/,
      '    </activity>']);
  const manifestPath = join(mobile, manifest);
  const intents = readFileSync(manifestPath, 'utf8')
    .replaceAll('android:label="Upload to Immich"', `android:label="Upload to ${appLabel}"`)
    .replaceAll('android:label="View in Immich"', `android:label="View in ${appLabel}"`);
  writeFileSync(manifestPath, intents);
  change('android/app/src/main/kotlin/app/alextran/immich/MainActivity.kt',
    ['    flutterEngine.plugins.add(PasskeyPlugin())', '    flutterEngine.plugins.add(PasskeyPlugin())\n    RenshiBridge(this).attach(flutterEngine)']);
  change('lib/pages/login/login.page.dart',
    ["import 'package:package_info_plus/package_info_plus.dart';\n", ''],
    ['body: LoginForm()', 'body: const LoginForm()'],
    [/    final appVersion = [\s\S]*?    return Scaffold\(/, '    return Scaffold('],
    ["'v${appVersion.value}'", "'Immich " + ref + "'"]);
  change('lib/widgets/forms/login/login_form.dart',
    [/^import 'dart:async';[\s\S]*?class LoginForm extends HookConsumerWidget \{\n  LoginForm\(\{super.key\}\);/,
      `import 'dart:async';
import 'dart:io';

import 'package:auto_route/auto_route.dart';
import 'package:flutter/material.dart';
import 'package:hooks_riverpod/hooks_riverpod.dart';
import 'package:immich_mobile/domain/models/store.model.dart';
import 'package:immich_mobile/entities/store.entity.dart';
import 'package:immich_mobile/extensions/build_context_extensions.dart';
import 'package:immich_mobile/generated/translations.g.dart';
import 'package:immich_mobile/infrastructure/repositories/settings.repository.dart';
import 'package:immich_mobile/presentation/renshi/login.dart';
import 'package:immich_mobile/providers/background_sync.provider.dart';
import 'package:immich_mobile/providers/feature_message.provider.dart';
import 'package:immich_mobile/providers/gallery_permission.provider.dart';
import 'package:immich_mobile/providers/view_intent/view_intent_handler.provider.dart';
import 'package:immich_mobile/providers/websocket.provider.dart';
import 'package:immich_mobile/repositories/permission.repository.dart';
import 'package:immich_mobile/routing/router.dart';

class LoginForm extends ConsumerWidget {
  const LoginForm({super.key});`],
    [/  final log = Logger\('LoginForm'\);[\s\S]*?    Future<void> handleSyncFlow\(\) async \{/,
      '  @override\n  Widget build(BuildContext context, WidgetRef ref) {\n    Future<void> handleSyncFlow() async {'],
    [/    Future<void> onLogin\(LoginResponse result\) async \{[\s\S]*$/,
      '    return RenshiLogin(finishLogin: finishLogin);\n  }\n}\n']);
  change('lib/pages/common/settings.page.dart',
    ["import 'package:immich_mobile/data/store.dart';\n", ''],
    ["import 'package:immich_mobile/providers/auth.provider.dart';", "import 'package:immich_mobile/presentation/renshi/settings.dart';"],
    [/    final isLoggedIn = [\s\S]*?    return values\.where\(.*\);/, '    return values.where((section) => visibleInRenshi(section.name));'],
    ['  beta(Icons.sync_outlined);', '  tsunagi(Icons.devices_outlined),\n  beta(Icons.sync_outlined);'],
    ['    SettingSection.beta => t.sync_status,', "    SettingSection.tsunagi => 'Tsunagi',\n    SettingSection.beta => t.sync_status,"],
    ['    SettingSection.beta => t.sync_status_subtitle,', "    SettingSection.tsunagi => 'Pair a device',\n    SettingSection.beta => t.sync_status_subtitle,"],
    ['    SettingSection.beta => const SyncStatusAndActions(),', '    SettingSection.tsunagi => const RenshiSettings(),\n    SettingSection.beta => const SyncStatusAndActions(),'],
    ['SettingSection.values.first', 'SettingSection.visible(ref).first'],
    ['      body: section.widget,', '      body: visibleInRenshi(section.name) ? section.widget : const RenshiSettings(),']);
  change('lib/widgets/common/app_bar_dialog/app_bar_profile_info.dart',
    ["import 'package:immich_mobile/providers/user.provider.dart';", `import 'package:immich_mobile/providers/user.provider.dart';
import 'package:immich_mobile/providers/websocket.provider.dart';`],
    ['        authState.userEmail,', `        ref.watch(websocketProvider.select((state) => state.isConnected)) ? context.t.online : context.t.offline,
        maxLines: 1,
        overflow: TextOverflow.ellipsis,`]);
  // Material ListTile caps trailing height regardless of the total tile height.
  // Keep the title and description at the system text size. Only scale down
  // the compact counter when its natural height exceeds the remaining space.
  const fitCounter = ['            trailing: Column(', `            trailing: FittedBox(
              fit: BoxFit.scaleDown,
              child: Column(
                mainAxisSize: MainAxisSize.min,`];
  change('lib/widgets/backup/backup_info_card.dart',
    fitCounter,
    ['            ),\n          ),\n\n          if (onTap', '              ),\n            ),\n          ),\n\n          if (onTap']);
  change('lib/pages/backup/backup.page.dart',
    ['const _RemainderCard(),', 'const RemainderCard(),'],
    ['class _RemainderCard extends ConsumerWidget {\n  const _RemainderCard();',
      'class RemainderCard extends ConsumerWidget {\n  const RemainderCard({super.key});'],
    fitCounter,
    ['            ),\n          ),\n          const Divider(height: 0),\n          const _PreparingStatus(),',
      '              ),\n            ),\n          ),\n          const Divider(height: 0),\n          const _PreparingStatus(),'],
    ['if (syncSuccess == null) {', 'if (syncSuccess != true || error == BackupError.syncFailed) {'],
    ['if (syncSuccess == false) {', 'if (syncSuccess != true) {'],
    ['      await backupNotifier.startForegroundBackup(currentUser.id);', `      if (mounted && ref.read(appConfigProvider).backup.enabled) {
        await backupNotifier.startForegroundBackup(currentUser.id);
      }`],
    ['                  const _BackupFooter(),', `                  if (error == BackupError.syncFailed)
                    Center(child: TextButton.icon(
                      onPressed: startBackup,
                      icon: const Icon(Icons.refresh),
                      label: Text(context.t.retry),
                    )),
                  const _BackupFooter(),`]);
  change('lib/pages/common/splash_screen.page.dart',
    ["import 'package:immich_mobile/providers/app_life_cycle.provider.dart';", `import 'package:immich_mobile/platform/renshi.g.dart';
import 'package:immich_mobile/presentation/renshi/session.dart';
import 'package:immich_mobile/providers/api.provider.dart';
import 'package:immich_mobile/providers/app_life_cycle.provider.dart';`],
    ['      final infoProvider = ref.read(serverInfoProvider.notifier);', `      var restored = false;
      try {
        restored = await restoreSession(
          ref.read(apiServiceProvider),
          RenshiSession(apiUrl: endpoint, accessToken: accessToken),
        );
      } catch (_) {
        log.warning('Could not restore the Tsunagi session');
      }
      if (!mounted || Store.tryGet(StoreKey.accessToken) != accessToken) {
        return;
      }
      if (!restored) {
        unawaited(context.router.replaceAll([const LoginRoute()]));
        return;
      }
      final infoProvider = ref.read(serverInfoProvider.notifier);`],
    [/        authNotifier\n            \.setOpenApiServiceEndpoint\(\)[\s\S]*?            \.then\(\n              \(sessionResumed\) async \{/,
      `        authNotifier.saveAuthInfo(accessToken: accessToken).then(
              (sessionResumed) async {`]);
  change('test/domain/services/background_worker_service_test.dart',
    ['useSequentialUpload: true,', 'useSequentialUpload: false,'],
    ["    test('syncs again and adds the uploads", `    test('retries an interrupted parallel batch before the next media change', () async {
      when(
        () => mockForegroundUploadService.uploadCandidates(
          any(), any(), callbacks: any(named: 'callbacks'), useSequentialUpload: false,
        ),
      ).thenAnswer((invocation) async {
        (invocation.positionalArguments[1] as Completer<void>).complete();
      });
      expect(await sut.onAndroidUpload(20), isTrue);
    });

    test('a failed worker finishes with retry instead of leaving a pending future', () async {
      stubUploads((_) async => throw StateError('interrupted'));
      expect(await sut.onAndroidUpload(20).timeout(const Duration(seconds: 5)), isTrue);
    });

    test('syncs again and adds the uploads`]);
  change('lib/domain/services/background_worker.service.dart',
    ['    final needsRetry = await runZonedGuarded(() async {', '    try {'],
    [/    \}, \(error, stack\) => dPrint\(\(\) => "Error in backup zone [^\n]*\n    return needsRetry \?\? true;/,
      '    } catch (error, stack) {\n      _logger.warning("Background upload failed", error, stack);\n      return true;\n    }'],
    ['useSequentialUpload: true,', 'useSequentialUpload: false,'],
    ['return failed > 0;', 'return failed > 0 || _cancellationToken.isCompleted;']);
  change('lib/providers/backup/backup_album.provider.dart',
    ['  Future<void> getAll() async {',
      '  Future<void>? _loading;\n\n  Future<void> getAll() => _loading ??= _load().whenComplete(() => _loading = null);\n\n  Future<void> _load() async {']);
  change('lib/pages/backup/backup_album_selection.page.dart',
    ["import 'package:flutter/material.dart';", "import 'package:flutter/foundation.dart';\nimport 'package:flutter/material.dart';"],
    ['  int _initialTotalAssetCount = 0;', `  int _initialTotalAssetCount = 0;
  Map<String, BackupSelection>? _initialSelection;
  Map<String, BackupSelection> _selectedAlbums(List<LocalAlbum> albums) => {
    for (final album in albums)
      if (album.backupSelection != BackupSelection.none) album.id: album.backupSelection,
  };`],
    ['    final albumCount = albums.length;', `    if (!isLoading) {
      _initialSelection ??= _selectedAlbums(albums);
    }
    final albumCount = albums.length;`],
    ['          if (totalChanged) {', `          final changed = _initialSelection != null &&
              !mapEquals(_initialSelection, _selectedAlbums(ref.read(backupAlbumProvider)));
          if (totalChanged || changed) {`]);
  change('android/app/src/main/kotlin/app/alextran/immich/background/BackgroundWorker.kt',
    [/      Log.i\(TAG, "Another background worker is running, skipping"\)\n      return Futures.immediateFuture\(Result.success\(\)\)/,
      '      return Futures.immediateFuture(Result.retry())'],
    ['private fun complete(success: Result) {', 'private fun complete(success: Result) {\n    if (isComplete) return'],
    ['onFailure = { _ -> onStopped() }', 'onFailure = { _ -> complete(Result.retry()) }']);
  // Backup is one Renshi screen that reads local state on entry. The upstream
  // page stays in the tree, unused, so version bumps still show its changes.
  change('lib/pages/backup/backup.page.dart',
    ["import 'dart:async';\n", "// ignore_for_file: unused_element\nimport 'dart:async';\n\nimport 'package:immich_mobile/presentation/renshi/backup.dart';\n"],
    ['ConsumerState<BackupPage> createState() => _BackupPageState();', 'ConsumerState<BackupPage> createState() => RenshiBackupState();']);
  // A media change seen while the app is open is skipped by design. Remember
  // it and run the worker once the app leaves the foreground, otherwise the
  // new photo waits for the next change or the next manual resume.
  change('android/app/src/main/kotlin/app/alextran/immich/background/BackgroundWorker.kt',
    ['      Log.i(TAG, "Foreground engine active, skipping background worker")',
      '      Log.i(TAG, "Foreground engine active, deferring background worker")\n      ctx.getSharedPreferences("renshi_background", Context.MODE_PRIVATE).edit().putBoolean("deferred", true).apply()']);
  change('android/app/src/main/kotlin/app/alextran/immich/background/BackgroundEngineLock.kt',
    ['    BackgroundWorkerPreferences(ctx).setLocked(false)\n',
      `    BackgroundWorkerPreferences(ctx).setLocked(false)
    val deferred = ctx.getSharedPreferences("renshi_background", Context.MODE_PRIVATE)
    if (deferred.getBoolean("deferred", false)) {
      deferred.edit().putBoolean("deferred", false).apply()
      BackgroundWorkerApiImpl.enqueueBackgroundWorker(ctx)
    }
`]);
  change('android/app/src/main/kotlin/app/alextran/immich/background/MediaObserver.kt',
    [/    \/\/ Enqueue backup worker only if there are new media changes[\s\S]*?    return Result.success\(\)/,
      `    if (BackgroundWorkerApiImpl.isBackgroundWorkerRunning()) {
      BackgroundWorkerApiImpl.enqueueBackgroundWorkerWhenConnected(ctx)
    } else {
      BackgroundWorkerApiImpl.enqueueBackgroundWorker(ctx)
    }
    return Result.success()`]);
  change('android/app/src/main/kotlin/app/alextran/immich/core/HttpClientManager.kt',
    ['if (parsed.map { it.host } == serverUrls.map { it.host }) return', 'if (parsed == serverUrls) return'],
    ['      return store.filter { it.matches(url) }', `      if (serverUrls.none { it.host == url.host && it.port == url.port && it.scheme == url.scheme }) return emptyList()
      return store.filter { it.matches(url) }`]);
  change('lib/presentation/widgets/images/thumbnail_tile.widget.dart',
    ["import 'package:immich_mobile/presentation/widgets/images/thumbnail.widget.dart';",
      "import 'package:immich_mobile/presentation/renshi/source.dart';\nimport 'package:immich_mobile/presentation/widgets/images/thumbnail.widget.dart';"],
    ['child: Thumbnail.fromAsset(asset: asset, size: widget.size, remoteSize: widget.remoteSize),',
      'child: SourceTile(id: asset?.remoteId, child: Thumbnail.fromAsset(asset: asset, size: widget.size, remoteSize: widget.remoteSize)),']);
  cpSync(join(here, 'overlay'), mobile, { recursive: true });
  return root;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  console.log(prepare(process.argv[2] || process.env.IMMICH_SOURCE, 'src', process.env.TSUNAGI_PREVIEW === 'true'));
}
