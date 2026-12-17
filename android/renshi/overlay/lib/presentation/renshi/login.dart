import 'dart:async';

import 'package:flutter/material.dart';
import 'package:hooks_riverpod/hooks_riverpod.dart';
import 'package:immich_mobile/domain/models/store.model.dart';
import 'package:immich_mobile/entities/store.entity.dart';
import 'package:immich_mobile/platform/renshi.g.dart';
import 'package:immich_mobile/presentation/renshi/session.dart';
import 'package:immich_mobile/providers/api.provider.dart';
import 'package:immich_mobile/providers/auth.provider.dart';
import 'package:immich_mobile/providers/infrastructure/platform.provider.dart';
import 'package:immich_mobile/providers/server_info.provider.dart';
import 'package:immich_mobile/services/widget.service.dart';

class RenshiLogin extends ConsumerStatefulWidget {
  final Future<void> Function() finishLogin;

  const RenshiLogin({super.key, required this.finishLogin});

  @override
  ConsumerState<RenshiLogin> createState() => _RenshiLoginState();
}

class _RenshiLoginState extends ConsumerState<RenshiLogin> with WidgetsBindingObserver {
  final _host = RenshiHost();
  final _code = TextEditingController();
  Timer? _timer;
  bool _active = true;
  bool _busy = false;
  String? _message;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    WidgetsBinding.instance.addPostFrameCallback((_) => _check());
  }

  @override
  void dispose() {
    _timer?.cancel();
    _code.dispose();
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    _active = state == AppLifecycleState.resumed;
    _timer?.cancel();
    if (_active) {
      unawaited(_check());
    }
  }

  Future<void> _pair() async {
    final code = _code.text.trim();
    if (_busy || code.length > 1536) {
      return;
    }
    try {
      if (await _host.pair(code)) {
        if (mounted) {
          _code.clear();
        }
        return;
      }
    } catch (_) {}
    if (mounted) {
      setState(() => _message = 'Requires Tsunagi with the same signing key');
    }
  }

  Future<void> _check() async {
    if (!mounted || !_active || _busy) {
      return;
    }
    _timer?.cancel();
    _busy = true;
    var retry = true;
    try {
      final session = await _host.session();
      if (!mounted || !_active) {
        return;
      }
      if (session == null) {
        setState(() => _message = 'Waiting for Tsunagi and your photo library');
        return;
      }
      if (!acceptEndpoint(session.apiUrl)) {
        setState(() => _message = 'Incompatible Tsunagi gateway');
        return;
      }
      final api = ref.read(apiServiceProvider);
      final auth = ref.read(authProvider.notifier);
      final widgets = ref.read(widgetServiceProvider);
      if (!await validateSession(api, session)) {
        if (mounted) {
          setState(() => _message = 'Waiting for a valid library session');
        }
        return;
      }
      if (!mounted) {
        return;
      }
      await Store.put(StoreKey.serverEndpoint, session.apiUrl);
      await Store.put(StoreKey.serverUrl, session.apiUrl);
      var saved = false;
      try {
        saved = await auth.saveAuthInfo(accessToken: session.accessToken);
      } finally {
        if (!saved) {
          await Future.wait([
            Store.delete(StoreKey.accessToken),
            widgets.clearCredentials(),
            networkApi.clearCookies(),
          ]);
        }
      }
      if (!saved) {
        if (mounted) {
          setState(() => _message = 'Waiting for a valid library session');
        }
        return;
      }
      retry = false;
      if (!mounted) {
        return;
      }
      unawaited(_prepareServerInfo());
      if (mounted) {
        await widget.finishLogin();
      }
    } catch (_) {
      if (mounted) {
        setState(() => _message = 'Library unavailable. Check Tsunagi and retry.');
      }
    } finally {
      _busy = false;
      if (mounted && _active && retry) {
        _timer = Timer(const Duration(seconds: 5), _check);
      }
    }
  }

  Future<void> _prepareServerInfo() async {
    try {
      await ref.read(serverInfoProvider.notifier).getServerInfo();
    } catch (_) {
      // The next websocket sync refreshes the server capabilities.
    }
  }

  @override
  Widget build(BuildContext context) {
    return SafeArea(
      child: Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 420),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Text('Renshi 連詩', style: Theme.of(context).textTheme.headlineLarge),
                const SizedBox(height: 12),
                const Text('Enter the one-time pairing code from Tsunagi, or scan a QR code in Tsunagi.'),
                const SizedBox(height: 24),
                TextField(
                  controller: _code,
                  maxLength: 1536,
                  obscureText: true,
                  autocorrect: false,
                  enableSuggestions: false,
                  decoration: const InputDecoration(labelText: 'Pairing code', counterText: ''),
                  onSubmitted: (_) => _pair(),
                ),
                const SizedBox(height: 16),
                FilledButton(onPressed: _pair, child: const Text('Continue in Tsunagi')),
                const SizedBox(height: 24),
                Text(_message ?? 'Checking library…'),
                TextButton(onPressed: _check, child: const Text('Retry')),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
