import 'dart:async';

import 'package:auto_route/auto_route.dart';
import 'package:flutter/material.dart';
import 'package:hooks_riverpod/hooks_riverpod.dart';
import 'package:immich_mobile/domain/models/album/local_album.model.dart';
import 'package:immich_mobile/domain/models/store.model.dart';
import 'package:immich_mobile/entities/store.entity.dart';
import 'package:immich_mobile/extensions/build_context_extensions.dart';
import 'package:immich_mobile/extensions/theme_extensions.dart';
import 'package:immich_mobile/models/server_info/server_disk_info.model.dart';
import 'package:immich_mobile/models/server_info/server_info.model.dart' show VersionStatus;
import 'package:immich_mobile/models/server_info/server_version.model.dart';
import 'package:immich_mobile/pages/backup/backup.page.dart';
import 'package:immich_mobile/providers/background_sync.provider.dart';
import 'package:immich_mobile/providers/backup/backup.provider.dart';
import 'package:immich_mobile/providers/backup/backup_album.provider.dart';
import 'package:immich_mobile/providers/infrastructure/settings.provider.dart';
import 'package:immich_mobile/providers/permission.provider.dart';
import 'package:immich_mobile/providers/server_info.provider.dart';
import 'package:immich_mobile/providers/sync_status.provider.dart';
import 'package:immich_mobile/providers/user.provider.dart';
import 'package:immich_mobile/routing/router.dart';
import 'package:immich_mobile/services/server_info.service.dart';
import 'package:immich_mobile/utils/url_helper.dart';
import 'package:permission_handler/permission_handler.dart';

/// Disk usage of the storage server. It is not auto-disposed, so the last
/// value is on screen immediately whenever the user returns to Backup.
final renshiServerStorageProvider = FutureProvider<ServerDiskInfo?>(
  (ref) => ref.read(serverInfoServiceProvider).getDiskInfo(),
);

/// One screen for the whole backup story. Opening it reads only local state;
/// the network is touched by an explicit refresh, not on every visit.
class RenshiBackupState extends ConsumerState<BackupPage> {
  bool _refreshing = false;

  @override
  void initState() {
    super.initState();
    final user = ref.read(currentUserProvider);
    if (user != null) {
      unawaited(ref.read(backupProvider.notifier).getBackupStatus(user.id));
    }
  }

  Future<void> _refresh() async {
    final user = ref.read(currentUserProvider);
    if (user == null || _refreshing) {
      return;
    }
    setState(() => _refreshing = true);
    final notifier = ref.read(backupProvider.notifier);
    try {
      notifier.updateSyncing(true);
      final ok = await ref.read(backgroundSyncProvider).syncRemote();
      notifier.updateError(ok ? BackupError.none : BackupError.syncFailed);
      await notifier.getBackupStatus(user.id);
      ref.invalidate(renshiServerStorageProvider);
      unawaited(ref.read(serverInfoProvider.notifier).getServerVersion());
    } finally {
      notifier.updateSyncing(false);
      if (mounted) {
        setState(() => _refreshing = false);
      }
    }
  }

  Future<void> _setEnabled(bool value) async {
    await ref.read(settingsProvider).write(.backupEnabled, value);
    final user = Store.tryGet(StoreKey.currentUser);
    final notifier = ref.read(backupProvider.notifier);
    if (!value || user == null) {
      notifier.stopForegroundBackup(reason: 'backup switched off');
      return;
    }
    await _refresh();
    if (mounted && ref.read(backupProvider).error == BackupError.none) {
      await notifier.startForegroundBackup(user.id);
    }
  }

  @override
  Widget build(BuildContext context) {
    final enabled = ref.watch(appConfigProvider.select((c) => c.backup.enabled));
    return Scaffold(
      appBar: AppBar(
        title: const Text('Backup'),
        actions: [
          IconButton(
            tooltip: 'Backup options',
            icon: const Icon(Icons.tune_rounded),
            onPressed: () => unawaited(context.pushRoute(const BackupOptionsRoute())),
          ),
        ],
      ),
      body: RefreshIndicator(
        onRefresh: _refresh,
        child: ListView(
          physics: const AlwaysScrollableScrollPhysics(),
          padding: const EdgeInsets.fromLTRB(16, 8, 16, 32),
          children: [
            _StatusCard(enabled: enabled, refreshing: _refreshing, onToggle: _setEnabled),
            const SizedBox(height: 12),
            const _ServerCard(),
            const _UploadsCard(),
            const _ProblemsCard(),
            const SizedBox(height: 12),
            const _AlbumsCard(),
          ],
        ),
      ),
    );
  }
}

Card _card(BuildContext context, {required Widget child, Color? tint}) => Card(
  elevation: 0,
  margin: EdgeInsets.zero,
  color: tint,
  shape: RoundedRectangleBorder(
    borderRadius: BorderRadius.circular(20),
    side: BorderSide(color: context.colorScheme.outlineVariant),
  ),
  child: Padding(padding: const EdgeInsets.all(16), child: child),
);

class _Stat extends StatelessWidget {
  const _Stat(this.label, this.value, {this.color});
  final String label;
  final String value;
  final Color? color;

  @override
  Widget build(BuildContext context) => Expanded(
    child: Column(
      children: [
        Text(
          value,
          style: context.textTheme.titleLarge?.copyWith(
            color: color,
            fontFeatures: const [FontFeature.tabularFigures()],
          ),
        ),
        Text(label, style: context.textTheme.labelMedium?.copyWith(color: context.colorScheme.onSurfaceSecondary)),
      ],
    ),
  );
}

class _StatusCard extends ConsumerWidget {
  const _StatusCard({required this.enabled, required this.refreshing, required this.onToggle});
  final bool enabled;
  final bool refreshing;
  final Future<void> Function(bool) onToggle;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final state = ref.watch(backupProvider);
    final sync = ref.watch(syncStatusProvider);
    final uploading = state.uploadItems.values.where((i) => i.isFailed != true && i.progress < 1).length;
    final total = state.totalCount;
    final done = state.backupCount;
    final remainder = state.remainderCount;
    final busy = refreshing || sync.isRemoteSyncing;

    final String headline;
    final IconData icon;
    Color? tone;
    if (!enabled) {
      headline = 'Backup is off';
      icon = Icons.pause_circle_outline_rounded;
    } else if (state.error == BackupError.syncFailed) {
      headline = 'Cannot reach the server';
      icon = Icons.cloud_off_rounded;
      tone = context.colorScheme.error;
    } else if (uploading > 0) {
      headline = 'Uploading $uploading ${uploading == 1 ? 'photo' : 'photos'}';
      icon = Icons.cloud_upload_outlined;
      tone = context.primaryColor;
    } else if (sync.isHashing) {
      headline = 'Preparing ${state.processingCount} photos';
      icon = Icons.hourglass_top_rounded;
      tone = context.primaryColor;
    } else if (remainder > 0) {
      headline = '$remainder waiting for upload';
      icon = Icons.schedule_rounded;
    } else {
      headline = 'All photos are safe';
      icon = Icons.verified_outlined;
      tone = context.primaryColor;
    }

    return _card(
      context,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(icon, color: tone, size: 28),
              const SizedBox(width: 12),
              Expanded(child: Text(headline, style: context.textTheme.titleMedium)),
              if (busy)
                const SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2))
              else
                Switch(value: enabled, onChanged: (v) => unawaited(onToggle(v))),
            ],
          ),
          const SizedBox(height: 14),
          ClipRRect(
            borderRadius: BorderRadius.circular(4),
            child: LinearProgressIndicator(minHeight: 6, value: total == 0 ? 0 : done / total),
          ),
          const SizedBox(height: 14),
          Row(
            children: [
              _Stat('On this phone', '$total'),
              _Stat('Backed up', '$done', color: context.primaryColor),
              _Stat('Remaining', '$remainder', color: remainder > 0 ? context.colorScheme.tertiary : null),
            ],
          ),
        ],
      ),
    );
  }
}

class _ServerCard extends ConsumerWidget {
  const _ServerCard();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final info = ref.watch(serverInfoProvider);
    final disk = ref.watch(renshiServerStorageProvider).valueOrNull;
    final url = getServerUrl();
    final parsed = url == null ? null : Uri.tryParse(url);
    final host = parsed == null || parsed.host == '127.0.0.1' || parsed.host == 'localhost'
        ? 'Tsunagi library'
        : parsed.host;
    final known = info.serverVersion != const ServerVersion(major: 0, minor: 0, patch: 0);
    final online = known && info.versionStatus != VersionStatus.error;

    return _card(
      context,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(Icons.dns_outlined, color: context.colorScheme.onSurfaceSecondary),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text('Storage server', style: context.textTheme.titleMedium),
                    Text(
                      known ? '$host · Immich ${info.serverVersion}' : host,
                      style: context.textTheme.bodySmall?.copyWith(color: context.colorScheme.onSurfaceSecondary),
                      overflow: TextOverflow.ellipsis,
                    ),
                  ],
                ),
              ),
              Icon(Icons.circle, size: 10, color: online ? Colors.green : context.colorScheme.outline),
            ],
          ),
          if (disk != null) ...[
            const SizedBox(height: 12),
            ClipRRect(
              borderRadius: BorderRadius.circular(4),
              child: LinearProgressIndicator(minHeight: 6, value: (disk.diskUsagePercentage / 100).clamp(0.0, 1.0)),
            ),
            const SizedBox(height: 6),
            Text(
              '${disk.diskUse} used of ${disk.diskSize} · ${disk.diskAvailable} free',
              style: context.textTheme.bodySmall?.copyWith(color: context.colorScheme.onSurfaceSecondary),
            ),
          ],
        ],
      ),
    );
  }
}

class _UploadsCard extends ConsumerWidget {
  const _UploadsCard();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final items = ref
        .watch(backupProvider.select((s) => s.uploadItems))
        .values
        .where((i) => i.isFailed != true)
        .toList();
    if (items.isEmpty) {
      return const SizedBox.shrink();
    }
    final shown = items.take(3).toList();

    return Padding(
      padding: const EdgeInsets.only(top: 12),
      child: _card(
        context,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Uploading now', style: context.textTheme.titleMedium),
            for (final item in shown) ...[
              const SizedBox(height: 12),
              Row(
                children: [
                  Expanded(child: Text(item.filename, overflow: TextOverflow.ellipsis)),
                  Text(
                    item.networkSpeedAsString,
                    style: context.textTheme.labelSmall?.copyWith(color: context.colorScheme.onSurfaceSecondary),
                  ),
                ],
              ),
              const SizedBox(height: 4),
              LinearProgressIndicator(value: item.progress.clamp(0.0, 1.0)),
            ],
            if (items.length > shown.length) ...[
              const SizedBox(height: 8),
              Text('and ${items.length - shown.length} more', style: context.textTheme.labelMedium),
            ],
          ],
        ),
      ),
    );
  }
}

class _ProblemsCard extends ConsumerWidget {
  const _ProblemsCard();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final state = ref.watch(backupProvider);
    final enabled = ref.watch(appConfigProvider.select((c) => c.backup.enabled));
    final notifications = ref.watch(notificationPermissionProvider);
    final battery = ref.watch(batteryOptimizationProvider).valueOrNull;
    final failed = state.uploadItems.values.where((i) => i.isFailed == true).toList();

    final problems = <Widget>[
      if (state.error == BackupError.syncFailed)
        const _Problem(Icons.cloud_off_rounded, 'The server did not answer. Pull down to retry.'),
      for (final item in failed.take(3))
        _Problem(Icons.error_outline_rounded, '${item.filename}: ${item.error ?? 'upload failed'}'),
      if (failed.length > 3) _Problem(Icons.error_outline_rounded, '${failed.length - 3} more uploads failed'),
      if (enabled && notifications != PermissionStatus.granted)
        _Problem(
          Icons.notifications_off_outlined,
          'Notifications are off, so Android may stop background uploads.',
          onTap: () => unawaited(ref.read(notificationPermissionProvider.notifier).requestNotificationPermission()),
        ),
      if (enabled && battery != null && battery != PermissionStatus.granted)
        _Problem(
          Icons.battery_alert_outlined,
          'Battery optimization may delay background uploads.',
          onTap: () => unawaited(openAppSettings()),
        ),
    ];
    if (problems.isEmpty) {
      return const SizedBox.shrink();
    }

    return Padding(
      padding: const EdgeInsets.only(top: 12),
      child: _card(
        context,
        tint: context.colorScheme.errorContainer.withValues(alpha: 0.25),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Needs attention', style: context.textTheme.titleMedium),
            ...problems,
          ],
        ),
      ),
    );
  }
}

class _Problem extends StatelessWidget {
  const _Problem(this.icon, this.text, {this.onTap});
  final IconData icon;
  final String text;
  final VoidCallback? onTap;

  @override
  Widget build(BuildContext context) => InkWell(
    onTap: onTap,
    child: Padding(
      padding: const EdgeInsets.only(top: 10),
      child: Row(
        children: [
          Icon(icon, size: 20, color: context.colorScheme.error),
          const SizedBox(width: 10),
          Expanded(child: Text(text, style: context.textTheme.bodyMedium)),
          if (onTap != null) const Icon(Icons.chevron_right_rounded),
        ],
      ),
    ),
  );
}

class _AlbumsCard extends ConsumerWidget {
  const _AlbumsCard();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final albums = ref.watch(backupAlbumProvider);
    final selected = albums.where((a) => a.backupSelection == BackupSelection.selected).map((a) => a.name).toList();
    final excluded = albums.where((a) => a.backupSelection == BackupSelection.excluded).map((a) => a.name).toList();

    return _card(
      context,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Expanded(child: Text('Folders to back up', style: context.textTheme.titleMedium)),
              TextButton(
                onPressed: () async {
                  await context.pushRoute(const BackupAlbumSelectionRoute());
                  final user = ref.read(currentUserProvider);
                  if (user != null) {
                    unawaited(ref.read(backupProvider.notifier).getBackupStatus(user.id));
                  }
                },
                child: const Text('Change'),
              ),
            ],
          ),
          Text(
            selected.isEmpty ? 'None selected' : selected.join(', '),
            style: context.textTheme.bodyMedium?.copyWith(color: context.primaryColor),
          ),
          if (excluded.isNotEmpty)
            Padding(
              padding: const EdgeInsets.only(top: 4),
              child: Text('Excluded: ${excluded.join(', ')}', style: context.textTheme.bodySmall),
            ),
          const SizedBox(height: 8),
          Align(
            alignment: Alignment.centerRight,
            child: TextButton.icon(
              icon: const Icon(Icons.list_alt_rounded),
              label: const Text('Upload details'),
              onPressed: () => unawaited(context.pushRoute(const UploadDetailRoute())),
            ),
          ),
        ],
      ),
    );
  }
}
