import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hooks_riverpod/hooks_riverpod.dart';
import 'package:http/io_client.dart';
import 'package:immich_mobile/infrastructure/repositories/network.repository.dart';
import 'package:immich_mobile/pages/backup/backup.page.dart';
import 'package:immich_mobile/pages/common/settings.page.dart';
import 'package:immich_mobile/platform/network_api.g.dart';
import 'package:immich_mobile/platform/renshi.g.dart';
import 'package:immich_mobile/presentation/renshi/login.dart';
import 'package:immich_mobile/presentation/renshi/session.dart';
import 'package:immich_mobile/presentation/renshi/settings.dart';
import 'package:immich_mobile/presentation/renshi/source.dart';
import 'package:immich_mobile/providers/backup/backup.provider.dart';
import 'package:immich_mobile/providers/sync_status.provider.dart';
import 'package:immich_mobile/services/api.service.dart';
import 'package:immich_mobile/utils/upload_speed_calculator.dart';
import 'package:immich_mobile/widgets/backup/backup_info_card.dart';
import 'package:immich_ui/immich_ui.dart' show SettingsActionTile, SettingsCard;

import 'providers/backup/backup_provider_test.dart' show MockBackgroundUploadService, MockForegroundUploadService;
import 'widget_tester_extensions.dart';

class _LoopbackHttp extends HttpOverrides {}

void main() {
  testWidgets('only offline tiles show their source and reveal the micro image on touch', (tester) async {
    Widget tile(String? name) => MaterialApp(home: OfflineTile(name: name, child: const Text('image')));
    await tester.pumpWidget(tile(null));
    expect(find.byType(ImageFiltered), findsNothing);
    await tester.pumpWidget(tile('Family'));
    expect(find.text('Family'), findsOneWidget);
    expect(find.byType(ImageFiltered), findsOneWidget);
    final gesture = await tester.startGesture(tester.getCenter(find.text('image')));
    await tester.pump();
    expect(tester.widget<ImageFiltered>(find.byType(ImageFiltered)).enabled, isFalse);
    await gesture.up();
    await tester.pump();
    expect(tester.widget<ImageFiltered>(find.byType(ImageFiltered)).enabled, isTrue);
  });
  testWidgets('Tsunagi uses the standard phone settings card and subpage', (tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    await tester.pumpConsumerWidget(const SettingsPage());
    expect(tester.takeException(), isNull);
    await tester.scrollUntilVisible(find.text('Tsunagi'), 250);
    expect(find.widgetWithText(SettingsCard, 'Tsunagi'), findsOneWidget);
    expect(find.byType(RenshiSettings), findsNothing);
    await tester.pumpConsumerWidget(const SettingsSubPage(SettingSection.tsunagi));
    expect(find.widgetWithText(SettingsActionTile, 'Pair a device'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('the separate Remainder tile fits while remote sync is spinning', (tester) async {
    await tester.pumpConsumerWidget(
      const MediaQuery(
        data: MediaQueryData(textScaler: TextScaler.linear(1.5)),
        child: Center(child: SizedBox(width: 312, child: RemainderCard())),
      ),
      overrides: [
        backupProvider.overrideWith(
          (_) => BackupNotifier(MockForegroundUploadService(), MockBackgroundUploadService(), UploadSpeedManager()),
        ),
      ],
    );
    final scope = ProviderScope.containerOf(tester.element(find.byType(RemainderCard)), listen: false);
    scope.read(syncStatusProvider.notifier).startRemoteSync();
    await tester.pump();
    expect(tester.takeException(), isNull);
    expect(find.byType(CircularProgressIndicator), findsOneWidget);
    expect(find.byType(ListTile), findsNWidgets(2));
    scope.read(syncStatusProvider.notifier).completeRemoteSync();
    await tester.pumpAndSettle();
    expect(find.byType(CircularProgressIndicator), findsNothing);
  });

  testWidgets('backup counters fit narrow screens with large text', (tester) async {
    for (final scale in [1.15, 1.5, 2.0]) {
      await tester.pumpConsumerWidget(
        MediaQuery(
          data: MediaQueryData(textScaler: TextScaler.linear(scale)),
          child: const Center(
            child: SizedBox(
              width: 312,
              child: BackupInfoCard(title: 'Pending', subtitle: 'Photos to upload', info: '3,000'),
            ),
          ),
        ),
      );
      expect(tester.takeException(), isNull);
      expect(find.text('3,000'), findsOneWidget);
      final card = tester.getRect(find.byType(Card));
      expect(card.contains(tester.getRect(find.text('3,000')).center), isTrue);
    }
  });

  test('a delegated session populates the native cookie jar before validation and clears it on denial', () async {
    final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    const channel = 'dev.flutter.pigeon.immich_mobile.NetworkApi';
    const setHeaders = BasicMessageChannel<Object?>('$channel.setRequestHeaders', NetworkApi.pigeonChannelCodec);
    const clear = BasicMessageChannel<Object?>('$channel.clearCookies', NetworkApi.pigeonChannelCodec);
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final url = 'http://127.0.0.1:${server.port}/api';
    final requests = <Object?>[];
    messenger.setMockDecodedMessageHandler(setHeaders, (message) async {
      requests.add(message);
      return <Object?>[null];
    });
    messenger.setMockDecodedMessageHandler(clear, (_) async {
      requests.add('clear');
      return <Object?>[null];
    });
    final client = IOClient(_LoopbackHttp().createHttpClient(null));
    NetworkRepository.client = client;
    var status = true;
    server.listen((request) async {
      requests.add('${request.method} ${request.uri.path}');
      request.response.headers.contentType = ContentType.json;
      request.response.write('{"authStatus":$status}');
      await request.response.close();
    });
    try {
      final session = RenshiSession(apiUrl: url, accessToken: 'test');
      final restarted = ApiService();
      expect(await restoreSession(restarted, RenshiSession(apiUrl: 'http://example.org/api', accessToken: 'test')), isFalse);
      expect(await restoreSession(restarted, session), isTrue);
      expect(restarted.apiClient.basePath, url);
      expect((await restarted.authenticationApi.validateAccessToken())?.authStatus, isTrue);
      expect(await validateSession(ApiService(), session), isTrue);
      status = false;
      expect(await validateSession(ApiService(), session), isFalse);
      expect(requests, [
        [{}, [url], 'test'], 'POST /api/auth/validateToken',
        [{}, [url], 'test'], 'POST /api/auth/validateToken',
        [{}, [url], 'test'], 'POST /api/auth/validateToken', 'clear',
      ]);
    } finally {
      messenger.setMockDecodedMessageHandler(setHeaders, null);
      messenger.setMockDecodedMessageHandler(clear, null);
      client.close();
      await server.close(force: true);
    }
  });

  testWidgets('a missing session waits and delegates pairing to the signed host', (tester) async {
    final messenger = tester.binding.defaultBinaryMessenger;
    const channel = 'dev.flutter.pigeon.immich_mobile.RenshiHost';
    const pair = BasicMessageChannel<Object?>('$channel.pair', RenshiHost.pigeonChannelCodec);
    const session = BasicMessageChannel<Object?>('$channel.session', RenshiHost.pigeonChannelCodec);
    final requests = <Object?>[];
    messenger.setMockDecodedMessageHandler(session, (_) async => <Object?>[null]);
    messenger.setMockDecodedMessageHandler(pair, (message) async {
      requests.add(message);
      return <Object?>[true];
    });
    await tester.pumpWidget(ProviderScope(
      child: MaterialApp(
        home: Scaffold(body: RenshiLogin(finishLogin: () async => fail('Cannot log in without a session'))),
      ),
    ));
    await tester.pumpAndSettle();
    expect(find.text('Waiting for Tsunagi and your photo library'), findsOneWidget);
    expect(find.byType(TextField), findsOneWidget);
    await tester.enterText(find.byType(TextField), '  invite  ');
    await tester.tap(find.text('Continue in Tsunagi'));
    await tester.pumpAndSettle();
    expect(requests, [['invite']]);
    expect(tester.widget<TextField>(find.byType(TextField)).controller!.text, isEmpty);
    await tester.pumpWidget(const SizedBox.shrink());
    messenger.setMockDecodedMessageHandler(session, null);
    messenger.setMockDecodedMessageHandler(pair, null);
  });

  test('future settings remain visible while network and auth stay managed by Tsunagi', () {
    for (final section in ['networking', 'passkeys', 'authentication', 'OAuth', 'serverUrl']) {
      expect(visibleInRenshi(section), isFalse);
    }
    for (final section in ['backup', 'newViewer', 'sync', 'timeline']) {
      expect(visibleInRenshi(section), isTrue);
    }
  });

  test('credentials can only go to the local Tsunagi gateway', () {
    expect(acceptEndpoint('http://127.0.0.1:23456/api'), isTrue);
    for (final invalid in [
      'http://remote/api',
      'https://127.0.0.1.example/api',
      'http://127.0.0.1:23456/api?redirect=away',
      'http://other@127.0.0.1:23456/api',
      'http://127.0.0.1:0/api',
      'http://127.0.0.1:23456/other',
    ]) {
      expect(acceptEndpoint(invalid), isFalse, reason: invalid);
    }
  });
}
