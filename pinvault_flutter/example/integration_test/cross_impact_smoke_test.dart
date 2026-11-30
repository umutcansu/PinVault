// Web <-> Mobile Cross-Impact Smoke Test against demo-server (or sample-host).
//
// Starts demo-server (`.claude/launch.json` "demo-server-espresso"), then run:
//
//   flutter test integration_test/cross_impact_smoke_test.dart -d emulator-5554 \
//     --dart-define=PINVAULT_SIGNING_KEY=$(curl -s http://localhost:8090/api/v1/signing-key | jq -r .publicKey)
//
// Optional overrides (e.g. for sample-host or iOS simulator):
//   --dart-define=PINVAULT_HOST=192.168.1.80
//   --dart-define=PINVAULT_HTTPS_PORT=6651
//   --dart-define=PINVAULT_RECOVERY_PORT=6656
//   --dart-define=PINVAULT_PINNED_PORT=443
//   --dart-define=PINVAULT_MGMT_URL=https://192.168.1.80:6655
//   --dart-define=PINVAULT_API_KEY=admin-key-123
//   --dart-define=PINVAULT_SCOPE=default-tls
//   --dart-define=PINVAULT_TARGET_HOST=www.example.com
//   --dart-define=PINVAULT_TARGET_URL=https://www.example.com/
//   --dart-define=PINVAULT_CONFIG_API_PINS=pin1,pin2
//
// Against sample-host from an emulator: `adb reverse tcp:6655 tcp:6655` (the
// management port binds 127.0.0.1), PINVAULT_HOST=<LAN IP>, HTTPS_PORT=6651,
// RECOVERY_PORT= (empty), MGMT_URL=https://localhost:6655, TARGET_HOST/TARGET_URL
// = the host's TARGET_HOST, CONFIG_API_PINS and SIGNING_KEY from
// `client-config.sh --properties` (host.bootstrapPin*, host.signingPublicKey).
//
// Without PINVAULT_SIGNING_KEY every test is skipped.
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:pinvault_flutter/pinvault_flutter.dart';

const _signingKey = String.fromEnvironment('PINVAULT_SIGNING_KEY');
const _host = String.fromEnvironment('PINVAULT_HOST', defaultValue: '10.0.2.2');
const _httpsPort = String.fromEnvironment('PINVAULT_HTTPS_PORT', defaultValue: '8091');
const _recoveryPort = String.fromEnvironment('PINVAULT_RECOVERY_PORT', defaultValue: '8093');
const _pinnedPort = String.fromEnvironment('PINVAULT_PINNED_PORT', defaultValue: '8443');
const _mgmtUrlOverride = String.fromEnvironment('PINVAULT_MGMT_URL');
const _apiKey = String.fromEnvironment('PINVAULT_API_KEY', defaultValue: 'admin-key-123');
const _scope = String.fromEnvironment('PINVAULT_SCOPE', defaultValue: 'default-tls');
const _targetHostOverride = String.fromEnvironment('PINVAULT_TARGET_HOST');
const _targetUrlOverride = String.fromEnvironment('PINVAULT_TARGET_URL');
const _configApiPinsOverride = String.fromEnvironment('PINVAULT_CONFIG_API_PINS');

const _defaultConfigApiPins = [
  'ziA0hyMDbayVXZ0g8AkkJz+wmKPZYjMAwb+GdNg5HYM=',
  'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
];
const _recoveryPins = [
  'WnVy/WigjwYatqBdJv6lM32kkpxMxYXwzgdlyrvVrTU=',
  'TOZS0AAIaxwCKUEIKWb3X/4h0S27clD6Aijou32QiQo=',
];

const _vaultKey = 'flutter-cross-impact-smoke';

String get _mgmtBaseUrl =>
    _mgmtUrlOverride.isNotEmpty ? _mgmtUrlOverride.replaceFirst(RegExp(r'/+$'), '') : 'http://$_host:8090';

String get _targetHost => _targetHostOverride.isNotEmpty ? _targetHostOverride : _host;

String get _targetUrl => _targetUrlOverride.isNotEmpty ? _targetUrlOverride : 'https://$_targetHost:$_pinnedPort/';

List<String> get _configApiPins => _configApiPinsOverride.isNotEmpty
    ? _configApiPinsOverride.split(',').map((s) => s.trim()).where((s) => s.isNotEmpty).toList()
    : _defaultConfigApiPins;

PinVaultConfig _config() => PinVaultConfig(
      configApis: [
        ConfigApiBlock(
          id: _scope,
          url: 'https://$_host:$_httpsPort/',
          bootstrapPins: [
            HostPin(hostname: _host, sha256: _configApiPins),
            if (_recoveryPort.isNotEmpty) HostPin(hostname: '$_host:$_recoveryPort', sha256: _recoveryPins),
          ],
          signaturePublicKey: _signingKey,
          serverScope: _scope,
        ),
      ],
      vaultFiles: [
        VaultFileConfig(
          key: _vaultKey,
          endpoint: 'api/v1/vault/$_vaultKey',
          configApi: _scope,
          storage: StorageStrategy.encryptedFile,
        ),
      ],
    );

/// Management API client against demo-server / sample-host.
class _Admin {
  _Admin() {
    // Allow self-signed TLS if PINVAULT_MGMT_URL points to an HTTPS management port (e.g. 6655).
    _client.badCertificateCallback = (_, _, _) => true;
  }

  final _client = HttpClient();

  Future<Object?> call(String method, String path, {Object? json, List<int>? bytes}) async {
    final request = await _client.openUrl(method, Uri.parse('$_mgmtBaseUrl$path'));
    request.headers.set('X-API-Key', _apiKey);
    if (json != null) {
      request.headers.contentType = ContentType.json;
      request.write(jsonEncode(json));
    } else if (bytes != null) {
      request.headers.contentType = ContentType.binary;
      request.add(bytes);
    }
    final response = await request.close();
    final text = await response.transform(utf8.decoder).join();
    if (response.statusCode >= 300) {
      throw StateError('$method $path -> ${response.statusCode}: $text');
    }
    return text.isEmpty ? null : jsonDecode(text);
  }

  Future<Map<String, dynamic>> getScopeConfig() async =>
      (await call('GET', '/api/v1/config/${Uri.encodeComponent(_scope)}'))! as Map<String, dynamic>;

  Future<Map<String, dynamic>> replaceHostPins(
    String hostname,
    List<String> sha256, {
    String? liveCheckOverride,
  }) async {
    final current = await getScopeConfig();
    final currentPins = (current['pins'] as List? ?? const []).cast<Map<String, dynamic>>();
    var found = false;
    final nextPins = <Map<String, dynamic>>[];
    for (final entry in currentPins) {
      if (entry['hostname'] == hostname) {
        found = true;
        nextPins.add({
          'hostname': hostname,
          'sha256': sha256,
          'forceUpdate': entry['forceUpdate'] == true,
          'mtls': entry['mtls'] == true,
          if (entry['clientCertVersion'] != null) 'clientCertVersion': entry['clientCertVersion'],
        });
      } else {
        nextPins.add(Map<String, dynamic>.from(entry));
      }
    }
    if (!found) {
      nextPins.add({'hostname': hostname, 'sha256': sha256, 'forceUpdate': false, 'mtls': false});
    }
    final query = <String>['configApiId=${Uri.encodeQueryComponent(_scope)}'];
    if (liveCheckOverride != null && liveCheckOverride.isNotEmpty) {
      query.add('liveCheckOverride=${Uri.encodeQueryComponent(liveCheckOverride)}');
    }
    final body = {
      'version': 0,
      'pins': nextPins,
      'forceUpdate': current['forceUpdate'] == true,
      'trustRoots': current['trustRoots'] ?? const <Object>[],
    };
    return (await call('PUT', '/api/v1/certificate-config?${query.join('&')}', json: body))! as Map<String, dynamic>;
  }

  Future<void> restoreConfig(Map<String, dynamic> baseline) async {
    final pins = ((baseline['pins'] as List?) ?? const []).cast<Map<String, dynamic>>().map((p) {
      final copy = Map<String, dynamic>.from(p);
      copy['forceUpdate'] = false;
      return copy;
    }).toList();
    final body = {
      'version': 0,
      'pins': pins,
      'forceUpdate': false,
      'trustRoots': baseline['trustRoots'] ?? const <Object>[],
    };
    await call(
      'PUT',
      '/api/v1/certificate-config?configApiId=${Uri.encodeQueryComponent(_scope)}&liveCheckOverride=smoke-teardown',
      json: body,
    );
    await call(
      'POST',
      '/api/v1/certificate-config/clear-force?configApiId=${Uri.encodeQueryComponent(_scope)}',
    );
  }

  void close() => _client.close(force: true);
}

String _randomPin() {
  final rng = Random.secure();
  final bytes = List<int>.generate(32, (_) => rng.nextInt(256));
  return base64Encode(bytes);
}

Future<void> _until(bool Function() condition) async {
  for (var i = 0; i < 120 && !condition(); i++) {
    await Future<void>.delayed(const Duration(milliseconds: 100));
  }
  expect(condition(), isTrue, reason: 'timed out waiting for condition');
}

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  final skip = _signingKey.isEmpty ? 'needs --dart-define=PINVAULT_SIGNING_KEY' : null;

  late _Admin admin;
  Map<String, dynamic>? baselineConfig;
  List<String>? originalTargetPins;
  var recordedVersion = 0;

  setUpAll(() async {
    if (skip != null) return;
    admin = _Admin();
    baselineConfig = await admin.getScopeConfig();
    final pins = ((baselineConfig!['pins'] as List?) ?? const []).cast<Map<String, dynamic>>();
    final targetEntry = pins.firstWhere(
      (p) => p['hostname'] == _targetHost,
      orElse: () => throw StateError('Baseline config for $_scope has no pin entry for $_targetHost'),
    );
    originalTargetPins = (targetEntry['sha256'] as List).cast<String>().toList();
  });

  tearDownAll(() async {
    if (skip != null) return;
    try {
      await PinVault.clearFile(_vaultKey).catchError((_) {});
      await PinVault.clearVaultTokens().catchError((_) => 0);
      await admin
          .call('DELETE', '/api/v1/config-apis/${Uri.encodeComponent(_scope)}/vault/$_vaultKey')
          .catchError((_) => null);
      if (baselineConfig != null) {
        await admin.restoreConfig(baselineConfig!);
      }
    } finally {
      admin.close();
    }
  });

  testWidgets('1) initial init and pinned HTTPS fetch records config version', (_) async {
    await PinVault.reset();
    final initResult = await PinVault.start(_config());
    expect(initResult, isA<InitResultReady>(), reason: '$initResult');

    recordedVersion = (initResult as InitResultReady).version;
    expect(recordedVersion, greaterThan(0));
    expect(await PinVault.currentVersion(), recordedVersion);

    final hostVersions = await PinVault.hostPinVersions();
    expect(hostVersions[_targetHost], isNotNull);

    final response = await PinVault.fetch(_targetUrl);
    expect(response.status, inInclusiveRange(200, 499));
  }, skip: skip != null);

  testWidgets('2) live server pin rotation bumps version and updateNow keeps client connected', (_) async {
    final backupPin = _randomPin();
    final rotatedPins = [...originalTargetPins!, backupPin];
    await admin.replaceHostPins(_targetHost, rotatedPins);

    final update = await PinVault.updateNow();
    expect(update, isA<UpdateResultUpdated>(), reason: '$update');
    final newVersion = (update as UpdateResultUpdated).newVersion;
    expect(newVersion, greaterThan(recordedVersion));
    recordedVersion = newVersion;

    expect(await PinVault.currentVersion(), recordedVersion);
    final activePins = await PinVault.pinsForHost(_targetHost);
    expect(activePins, isNotNull);
    expect(activePins, contains(backupPin));

    final response = await PinVault.fetch(_targetUrl);
    expect(response.status, inInclusiveRange(200, 499));
  }, skip: skip != null);

  testWidgets('3) live wrong pin causes mismatch; restoring pin triggers automatic recovery without restart', (_) async {
    final events = <PinVaultConnectionEvent>[];
    final subscription = PinVault.addConnectionListener(events.add);

    try {
      await admin.replaceHostPins(
        _targetHost,
        [_randomPin(), _randomPin()],
        liveCheckOverride: 'flutter-cross-impact-wrong-pin',
      );

      final wrongUpdate = await PinVault.updateNow();
      expect(wrongUpdate, isA<UpdateResultUpdated>(), reason: '$wrongUpdate');
      final wrongVersion = (wrongUpdate as UpdateResultUpdated).newVersion;
      expect(wrongVersion, greaterThan(recordedVersion));

      await expectLater(
        PinVault.fetch(_targetUrl),
        throwsA(isA<PinVaultError>().having((e) => e.code, 'code', PinVaultErrorCode.fetch)),
      );
      await _until(() => events.whereType<ConnectionEvent>().any((e) => !e.success));

      // Fix the pins on the server; the next fetch must auto-recover without calling start()/updateNow().
      await admin.replaceHostPins(_targetHost, originalTargetPins!);

      final recovered = await PinVault.fetch(_targetUrl);
      expect(recovered.status, inInclusiveRange(200, 499));

      final recoveredVersion = await PinVault.currentVersion();
      expect(recoveredVersion, greaterThan(wrongVersion));
      recordedVersion = recoveredVersion;

      await _until(
        () => events.whereType<ConfigUpdateEvent>().any((e) => e.status == 'UPDATED' && e.newVersion >= recoveredVersion),
      );
      await _until(() => events.whereType<ConnectionEvent>().any((e) => e.success));
    } finally {
      await subscription.cancel();
    }
  }, skip: skip != null);

  testWidgets('4) live force update toggle re-applies same version then returns to alreadyCurrent', (_) async {
    expect(await PinVault.updateNow(), isA<UpdateResultAlreadyCurrent>());
    final beforeVersion = await PinVault.currentVersion();

    await admin.call(
      'POST',
      '/api/v1/certificate-config/force-update/${Uri.encodeComponent(_targetHost)}?configApiId=${Uri.encodeQueryComponent(_scope)}',
    );
    try {
      final forced = await PinVault.updateNow();
      expect(forced, isA<UpdateResultUpdated>(), reason: '$forced');
      expect((forced as UpdateResultUpdated).newVersion, beforeVersion);
      expect(await PinVault.currentVersion(), beforeVersion);
    } finally {
      await admin.call(
        'POST',
        '/api/v1/certificate-config/clear-force/${Uri.encodeComponent(_targetHost)}?configApiId=${Uri.encodeQueryComponent(_scope)}',
      );
    }

    expect(await PinVault.updateNow(), isA<UpdateResultAlreadyCurrent>());
  }, skip: skip != null);

  testWidgets('5) live vault upload v1 -> v2 and policy public -> token -> public', (_) async {
    final vaultBase = '/api/v1/config-apis/${Uri.encodeComponent(_scope)}/vault';
    final stamp = DateTime.now().millisecondsSinceEpoch;
    final v1Text = '{"smoke":"v1","ts":$stamp}';
    final v2Text = '{"smoke":"v2","ts":$stamp}';

    await PinVault.clearFile(_vaultKey);

    // Upload v1 (public) -> fetchFile + loadFile
    final up1 = await admin.call('PUT', '$vaultBase/$_vaultKey?policy=public', bytes: utf8.encode(v1Text))
        as Map<String, dynamic>;
    final v1 = int.parse(up1['version'].toString());
    final f1 = await PinVault.fetchFile(_vaultKey);
    expect(f1, isA<VaultFileUpdated>(), reason: '$f1');
    expect((f1 as VaultFileUpdated).version, v1);
    expect(await PinVault.loadFile(_vaultKey), v1Text);

    // Upload v2 (public) -> fetchFile sees v2 + loadFile returns v2
    final up2 = await admin.call('PUT', '$vaultBase/$_vaultKey?policy=public', bytes: utf8.encode(v2Text))
        as Map<String, dynamic>;
    final v2 = int.parse(up2['version'].toString());
    expect(v2, greaterThan(v1));
    final f2 = await PinVault.fetchFile(_vaultKey);
    expect(f2, isA<VaultFileUpdated>(), reason: '$f2');
    expect((f2 as VaultFileUpdated).version, v2);
    expect(await PinVault.loadFile(_vaultKey), v2Text);

    // Flip policy public -> token -> fetchFile without token is refused
    await admin.call(
      'PUT',
      '$vaultBase/$_vaultKey/policy',
      json: {'access_policy': 'token', 'encryption': 'plain'},
    );
    final tokenRefused = await PinVault.fetchFile(_vaultKey);
    expect(tokenRefused, isA<VaultFileFailed>(), reason: '$tokenRefused');

    // Flip policy token -> public: policy change keeps version v2 (C07), so
    // cached device gets 304 (AlreadyCurrent), and after clearFile downloads v2 fresh.
    await admin.call(
      'PUT',
      '$vaultBase/$_vaultKey/policy',
      json: {'access_policy': 'public', 'encryption': 'plain'},
    );
    final reopened = await PinVault.fetchFile(_vaultKey);
    expect(reopened, isA<VaultFileAlreadyCurrent>(), reason: '$reopened');
    expect((reopened as VaultFileAlreadyCurrent).version, greaterThanOrEqualTo(v2));
    await PinVault.clearFile(_vaultKey);
    final fresh = await PinVault.fetchFile(_vaultKey);
    expect(fresh, isA<VaultFileUpdated>(), reason: '$fresh');
    expect((fresh as VaultFileUpdated).version, greaterThanOrEqualTo(v2));
    expect(await PinVault.loadFile(_vaultKey), v2Text);
  }, skip: skip != null);
}
