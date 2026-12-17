import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hooks_riverpod/hooks_riverpod.dart';
import 'package:http/io_client.dart';
import 'package:immich_mobile/infrastructure/repositories/network.repository.dart';
import 'package:immich_mobile/platform/network_api.g.dart';
import 'package:immich_mobile/platform/renshi.g.dart';
import 'package:immich_mobile/presentation/renshi/login.dart';
import 'package:immich_mobile/presentation/renshi/session.dart';
import 'package:immich_mobile/presentation/renshi/settings.dart';
import 'package:immich_mobile/services/api.service.dart';

class _LoopbackHttp extends HttpOverrides {}

void main() {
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
      expect(await validateSession(ApiService(), session), isTrue);
      status = false;
      expect(await validateSession(ApiService(), session), isFalse);
      expect(requests, [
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
