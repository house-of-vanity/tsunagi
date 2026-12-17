import 'package:flutter/material.dart';
import 'package:immich_mobile/platform/renshi.g.dart';

final _managed = RegExp(r'^(networking|network|passkeys?|authentication|auth|oauth|serverUrl|login)$', caseSensitive: false);
bool visibleInRenshi(String name) => !_managed.hasMatch(name);

class RenshiSettings extends StatelessWidget {
  const RenshiSettings({super.key});

  @override
  Widget build(BuildContext context) {
    return ListTile(
      leading: const Icon(Icons.devices_outlined),
      title: const Text('Tsunagi'),
      subtitle: const Text('Pair a device'),
      onTap: () async {
        if (!await RenshiHost().pair('') && context.mounted) {
          ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Requires Tsunagi')));
        }
      },
    );
  }
}
