import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:ui' show ImageFilter;

import 'package:flutter/material.dart';
import 'package:immich_mobile/platform/renshi.g.dart';
import 'package:immich_mobile/presentation/renshi/session.dart';

// One lookup per visible batch. Forget entries when the grid releases them.
class _Sources {
  final tiles = <_SourceTileState>{};
  Timer? timer;
  bool running = false;
  bool dirty = false;

  void schedule() {
    dirty = true;
    if (running) {
      return;
    }
    timer?.cancel();
    timer = Timer(const Duration(milliseconds: 125), refresh);
  }

  Future<void> refresh() async {
    if (running || tiles.isEmpty) {
      return;
    }
    running = true;
    dirty = false;
    final client = HttpClient()..connectionTimeout = const Duration(seconds: 3);
    try {
      final session = await RenshiHost().session().timeout(const Duration(seconds: 4));
      if (session == null || !acceptEndpoint(session.apiUrl) || session.accessToken.isEmpty) {
        return;
      }
      final ids = tiles.map((s) => s.widget.id).whereType<String>().toSet().toList();
      final url = Uri.parse(session.apiUrl).replace(path: '/api/auth/renshi/availability');
      for (var start = 0; start < ids.length; start += 128) {
        final batch = ids.skip(start).take(128).toSet();
        final request = await client.postUrl(url);
        request.followRedirects = false;
        request.headers.contentType = ContentType.json;
        final token = session.accessToken;
        request.headers.set(HttpHeaders.authorizationHeader, 'Bearer $token');
        request.write(jsonEncode({'ids': batch.toList()}));
        final response = await request.close().timeout(const Duration(seconds: 6));
        if (response.statusCode != 200) {
          return;
        }
        final json = await utf8.decoder.bind(response).join().timeout(const Duration(seconds: 5));
        final offline = <String, String>{};
        for (final item in jsonDecode(json) as List) {
          if (item['offline'] == true) {
            offline[item['id'] as String] = item['name'] as String;
          }
        }
        for (final tile in tiles) {
          if (batch.contains(tile.widget.id)) {
            tile.updateName(offline[tile.widget.id]);
          }
        }
      }
    } catch (_) {
      // The desktop may be restarting. Retain the last known state in this grid.
    } finally {
      client.close(force: true);
      running = false;
      if (tiles.isNotEmpty) {
        timer = Timer(dirty ? const Duration(milliseconds: 125) : const Duration(seconds: 15), refresh);
      }
    }
  }
}

class SourceTile extends StatefulWidget {
  final String? id;
  final Widget child;
  const SourceTile({super.key, required this.id, required this.child});

  @override
  State<SourceTile> createState() => _SourceTileState();
}

class _SourceTileState extends State<SourceTile> {
  static final _sources = _Sources();
  String? name;

  void updateName(String? value) {
    if (name != value && mounted) {
      setState(() => name = value);
    }
  }

  void subscribe() {
    name = null;
    _sources.tiles.remove(this);
    if (widget.id != null) {
      _sources.tiles.add(this);
      _sources.schedule();
    }
  }

  @override
  void initState() {
    super.initState();
    subscribe();
  }

  @override
  void didUpdateWidget(SourceTile oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.id != widget.id) {
      subscribe();
    }
  }

  @override
  void dispose() {
    _sources.tiles.remove(this);
    if (_sources.tiles.isEmpty) {
      _sources.timer?.cancel();
    }
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => OfflineTile(key: ValueKey(widget.id), name: name, child: widget.child);
}

class OfflineTile extends StatefulWidget {
  final String? name;
  final Widget child;
  const OfflineTile({super.key, required this.name, required this.child});

  @override
  State<OfflineTile> createState() => _OfflineTileState();
}

class _OfflineTileState extends State<OfflineTile> {
  bool revealed = false;

  @override
  Widget build(BuildContext context) {
    final name = widget.name;
    if (name == null) {
      return widget.child;
    }
    return Listener(
      behavior: HitTestBehavior.translucent,
      onPointerDown: (_) => setState(() => revealed = true),
      onPointerUp: (_) => setState(() => revealed = false),
      onPointerCancel: (_) => setState(() => revealed = false),
      child: ClipRect(
        child: Stack(
          fit: StackFit.expand,
          children: [
            ImageFiltered(enabled: !revealed, imageFilter: ImageFilter.blur(sigmaX: 2, sigmaY: 2), child: widget.child),
            PositionedDirectional(
              start: 4,
              bottom: 4,
              end: 4,
              child: Align(
                alignment: AlignmentDirectional.centerStart,
                child: DecoratedBox(
                  decoration: BoxDecoration(color: Colors.black54, borderRadius: BorderRadius.circular(5)),
                  child: Padding(
                    padding: const EdgeInsets.symmetric(horizontal: 5, vertical: 3),
                    child: Text(
                      name,
                      semanticsLabel: 'Offline, $name',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(fontSize: 11, color: Colors.white, decoration: TextDecoration.none),
                    ),
                  ),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
