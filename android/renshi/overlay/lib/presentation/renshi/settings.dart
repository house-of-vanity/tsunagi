import 'package:flutter/material.dart';
import 'package:immich_mobile/platform/renshi.g.dart';
import 'package:immich_ui/immich_ui.dart' show SettingsActionTile;

final _managed = RegExp(r'^(networking|network|passkeys?|authentication|auth|oauth|serverUrl|login)$', caseSensitive: false);
bool visibleInRenshi(String name) => !_managed.hasMatch(name);

class RenshiSettings extends StatelessWidget {
  const RenshiSettings({super.key});

  @override
  Widget build(BuildContext context) {
    return ListView(
      children: [
        SettingsActionTile(
          title: 'Pair a device',
          subtitle: 'Open My devices in Tsunagi to enter an invitation code.',
          onActionTap: () async {
            if (!await RenshiHost().pair('') && context.mounted) {
              ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Requires Tsunagi')));
            }
          },
        ),
      ],
    );
  }
}
