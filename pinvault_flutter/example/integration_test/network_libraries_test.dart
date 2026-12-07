// Dio and package:http over PinVault.fetch, end to end against the repo's
// demo-server (start it as for demo_server_test.dart):
//
//   flutter test integration_test/network_libraries_test.dart -d <device> \
//     --dart-define=PINVAULT_SIGNING_KEY=$(curl -s localhost:8090/api/v1/signing-key | jq -r .publicKey)
//
// The same --dart-define values as demo_server_test.dart pick the host and
// ports (iOS simulator: PINVAULT_HOST=<the Mac's LAN address>,
// PINVAULT_PINNED_PORT=8444, PINVAULT_UNPINNED_PORT=8443).
//
// The pinned port answers, the other port's certificate is refused, and after
// the server gives the pinned mock host a new certificate (regenerate-cert,
// as an operator would) the next request recovers: the native client sees the
// mismatch, fetches the new config and retries. The test changes that mock
// host's certificate on the server it runs against.
import 'dart:convert';
import 'dart:io';

import 'package:dio/dio.dart';
import 'package:example/network_libraries/pinvault_dio_adapter.dart';
import 'package:example/network_libraries/pinvault_http_client.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:integration_test/integration_test.dart';
import 'package:pinvault_flutter/pinvault_flutter.dart';

const _signingKey = String.fromEnvironment('PINVAULT_SIGNING_KEY');
const _apiKey = String.fromEnvironment('PINVAULT_API_KEY', defaultValue: 'admin-key-123');
const _host = String.fromEnvironment('PINVAULT_HOST', defaultValue: '10.0.2.2');
const _pinned = String.fromEnvironment('PINVAULT_PINNED_PORT', defaultValue: '8443');
const _unpinned = String.fromEnvironment('PINVAULT_UNPINNED_PORT', defaultValue: '8444');

// The demo-server's TLS Config API (8091) and its recovery door's CA (8093).
const _configApiPins = [
  'ziA0hyMDbayVXZ0g8AkkJz+wmKPZYjMAwb+GdNg5HYM=',
  'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
];
const _recoveryPins = [
  'WnVy/WigjwYatqBdJv6lM32kkpxMxYXwzgdlyrvVrTU=',
  'TOZS0AAIaxwCKUEIKWb3X/4h0S27clD6Aijou32QiQo=',
];

final _config = PinVaultConfig(configApis: [
  ConfigApiBlock(
    id: 'default-tls',
    url: 'https://$_host:8091/',
    bootstrapPins: const [
      HostPin(hostname: _host, sha256: _configApiPins),
      HostPin(hostname: '$_host:8093', sha256: _recoveryPins),
    ],
    signaturePublicKey: _signingKey,
    serverScope: 'default-tls',
  ),
]);

/// The operator's "new certificate" button for the mock host on [_pinned].
Future<void> _regenerateMockHostCertificate() async {
  final client = HttpClient();
  try {
    final request = await client.postUrl(Uri.parse('http://$_host:8090/api/v1/hosts/$_host/regenerate-cert'));
    request.headers
      ..set('X-API-Key', _apiKey)
      ..set('X-Scope', 'default')
      ..contentType = ContentType.json;
    final response = await request.close();
    final text = await response.transform(utf8.decoder).join();
    if (response.statusCode >= 300) throw StateError('regenerate-cert: ${response.statusCode} $text');
  } finally {
    client.close(force: true);
  }
  // The mock host restarts with the new certificate.
  await Future<void>.delayed(const Duration(seconds: 3));
}

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  final skip = _signingKey.isEmpty;

  testWidgets('Dio and package:http: right pin, wrong pin, pin change', (_) async {
    final result = await PinVault.start(_config);
    expect(result, isA<InitResultReady>(), reason: '$result');

    final dio = Dio()..httpClientAdapter = PinVaultDioAdapter();
    final client = PinVaultHttpClient();

    // Right pin: the mock host on the pinned port answers through both.
    final viaDio = await dio.get<String>('https://$_host:$_pinned/');
    expect(viaDio.statusCode, 200);
    expect(viaDio.data, contains('PinVault Mock Server'));
    final viaHttp = await client.get(Uri.parse('https://$_host:$_pinned/'));
    expect(viaHttp.statusCode, 200);
    expect(viaHttp.body, contains('PinVault Mock Server'));

    // Wrong pin: same host name, a certificate the config does not pin.
    await expectLater(
      dio.get<String>('https://$_host:$_unpinned/'),
      throwsA(isA<DioException>()
          .having((e) => e.type, 'type', DioExceptionType.connectionError)
          .having((e) => e.error, 'error', isA<PinVaultError>())),
    );
    await expectLater(client.get(Uri.parse('https://$_host:$_unpinned/')), throwsA(isA<http.ClientException>()));

    // Pin change: the server gives the host a new certificate; the version the
    // device holds pins the old one. The next request recovers on its own.
    final before = await PinVault.pinsForHost(_host);
    await _regenerateMockHostCertificate();
    final recovered = await dio.get<String>('https://$_host:$_pinned/');
    expect(recovered.statusCode, 200);
    expect(recovered.data, contains('PinVault Mock Server'));
    final afterDio = await PinVault.pinsForHost(_host);
    expect(afterDio, isNot(equals(before)), reason: 'the device took the new pins');

    await _regenerateMockHostCertificate();
    final recoveredHttp = await client.get(Uri.parse('https://$_host:$_pinned/'));
    expect(recoveredHttp.statusCode, 200);
    expect(await PinVault.pinsForHost(_host), isNot(equals(afterDio)), reason: 'the device took the new pins');
  }, skip: skip);
}
