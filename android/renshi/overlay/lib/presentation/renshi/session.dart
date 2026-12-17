import 'package:immich_mobile/infrastructure/repositories/network.repository.dart';
import 'package:immich_mobile/platform/renshi.g.dart';
import 'package:immich_mobile/providers/infrastructure/platform.provider.dart';
import 'package:immich_mobile/services/api.service.dart';

bool acceptEndpoint(String endpoint) {
  final uri = Uri.tryParse(endpoint);
  return uri != null &&
      uri.scheme == 'http' &&
      uri.host == '127.0.0.1' &&
      uri.hasPort &&
      uri.port > 0 &&
      uri.port <= 65535 &&
      endpoint == 'http://127.0.0.1:${uri.port}/api';
}

Future<bool> validateSession(ApiService api, RenshiSession session) async {
  if (!acceptEndpoint(session.apiUrl) || session.accessToken.isEmpty) {
    return false;
  }
  var authorized = false;
  try {
    api.setEndpoint(session.apiUrl);
    await api.setDeviceInfoHeader();
    await NetworkRepository.setHeaders(const {}, [session.apiUrl], token: session.accessToken);
    final result = await api.authenticationApi.validateAccessToken().timeout(const Duration(seconds: 10));
    authorized = result?.authStatus == true;
    return authorized;
  } finally {
    if (!authorized) {
      await networkApi.clearCookies();
    }
  }
}
