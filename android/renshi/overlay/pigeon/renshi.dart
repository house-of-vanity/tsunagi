import 'package:pigeon/pigeon.dart';

@ConfigurePigeon(
  PigeonOptions(
    dartOut: 'lib/platform/renshi.g.dart',
    kotlinOut: 'android/app/src/main/kotlin/app/alextran/immich/renshi/Renshi.g.kt',
    kotlinOptions: KotlinOptions(package: 'app.alextran.immich.renshi'),
    dartPackageName: 'immich_mobile',
  ),
)
class RenshiSession {
  final String apiUrl;
  final String accessToken;
  RenshiSession({required this.apiUrl, required this.accessToken});
}

@HostApi()
abstract class RenshiHost {
  bool pair(String code);
  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  RenshiSession? session();
}
