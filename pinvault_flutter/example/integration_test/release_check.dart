// A release-build check of the plugin's native security file rules, run as
// the app itself (integration tests cannot run in release mode). Each check
// prints `PVRC <name> PASS|FAIL <detail>` to logcat (tag `flutter`) and the
// last line is `PVRC DONE <passed>/<total>`. See scripts/release_check.sh.
import 'package:flutter/material.dart';
import 'package:pinvault_flutter/pinvault_flutter.dart';

const _host = String.fromEnvironment('PINVAULT_HOST', defaultValue: '10.0.2.2');
const _pinned = String.fromEnvironment('PINVAULT_PINNED_PORT', defaultValue: '8443');
const _unpinned = String.fromEnvironment('PINVAULT_UNPINNED_PORT', defaultValue: '8444');
// false = the build carries no native acknowledgement of the file's relaxation
// (scripts/release_check.sh builds the app both ways).
const _acknowledged = bool.fromEnvironment('PINVAULT_ACKNOWLEDGED', defaultValue: true);

// The pins, signing key and scope come from the native security file the
// script writes; Dart names the block and may only repeat those values.
ConfigApiBlock _signed({List<HostPin>? pins, bool? allowUnsigned, String? configEndpoint, String? clientCertLabel}) =>
    ConfigApiBlock(
      id: 'default-tls',
      url: 'https://$_host:8091/',
      bootstrapPins: pins,
      allowUnsigned: allowUnsigned,
      configEndpoint: configEndpoint,
      clientCertLabel: clientCertLabel,
    );

final _lines = <String>[];
var _passed = 0;
var _total = 0;

void _report(String name, bool ok, Object? detail) {
  _total++;
  if (ok) _passed++;
  final line = 'PVRC $name ${ok ? 'PASS' : 'FAIL'} $detail';
  _lines.add(line);
  // ignore: avoid_print
  print(line);
}

Future<void> _check(String name, Future<Object?> Function() body) async {
  try {
    final detail = await body();
    _report(name, true, detail ?? '');
  } catch (e) {
    _report(name, false, e);
  }
}

/// Expects [future] to fail with [code], for the reason [because] names.
Future<String> _refused(Future<Object?> future, PinVaultErrorCode code, [String because = '']) async {
  try {
    final value = await future;
    throw StateError('not refused: $value');
  } on PinVaultError catch (e) {
    if (e.code != code || !e.message.contains(because)) {
      throw StateError('refused with ${e.code.wire}, not for "$because": ${e.message}');
    }
    return '${e.code.wire}: ${e.message}';
  }
}

/// The build without the acknowledgement: the file's `unsigned-tls` block has
/// `allowUnsigned`, so no start is accepted, whichever block Dart asks for,
/// and the error gives the line to add.
Future<void> _runUnacknowledged() async {
  await _check('a relaxation of the file needs the native acknowledgement', () => _refused(
        PinVault.start(PinVaultConfig(configApis: [_signed()])),
        PinVaultErrorCode.invalidConfig,
        'android:value="unsigned-tls:allowUnsigned"',
      ));
  final done = 'PVRC DONE $_passed/$_total';
  _lines.add(done);
  // ignore: avoid_print
  print(done);
}

Future<void> _run() async {
  await _check('debug logging is off', () async {
    if (await PinVault.enableDebugLogging()) throw StateError('enabled in a release build');
    return null;
  });

  // The paths and the label come from the file; it gives none here, so the
  // library's defaults are the only values Dart may send.
  await _check('Dart cannot move the config path', () => _refused(
        PinVault.start(PinVaultConfig(configApis: [_signed(configEndpoint: 'x/y')])),
        PinVaultErrorCode.invalidConfig,
        'configEndpoint',
      ));

  await _check('Dart cannot give the block another identity', () => _refused(
        PinVault.start(PinVaultConfig(configApis: [_signed(clientCertLabel: 'acme')])),
        PinVaultErrorCode.invalidConfig,
        'copy "clientCertLabel": "acme" into that block of the file',
      ));

  await _check('a label no block of the file uses is refused', () => _refused(
        PinVault.isEnrolled('acme'),
        PinVaultErrorCode.invalidArgument,
        'acme',
      ));

  await _check('a host identity cannot be named as a label', () => _refused(
        PinVault.isEnrolled('host_example.com'),
        PinVaultErrorCode.invalidArgument,
        'host_',
      ));

  await _check('Dart cannot add a relaxation', () => _refused(
        PinVault.start(PinVaultConfig(configApis: [_signed(allowUnsigned: true)])),
        PinVaultErrorCode.invalidConfig,
        'allowUnsigned: refused; the app\'s native security file',
      ));

  await _check('Dart cannot change the pins', () => _refused(
        PinVault.start(PinVaultConfig(configApis: [
          _signed(pins: const [HostPin(hostname: _host, sha256: [
            'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=',
            'CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=',
          ])]),
        ])),
        PinVaultErrorCode.invalidConfig,
        'bootstrapPins: differs from the app\'s native security file',
      ));

  await _check('Dart cannot add a Config API', () => _refused(
        PinVault.start(const PinVaultConfig(configApis: [
          ConfigApiBlock(id: 'not-in-the-file', url: 'https://$_host:8091/', allowUnsigned: true),
        ])),
        PinVaultErrorCode.invalidConfig,
        "'not-in-the-file' is not declared in the app's native security file",
      ));

  // The device's identity goes to the renewal address: Dart may give it only
  // where the file names one (this file names none).
  await _check('Dart cannot add an identity address', () => _refused(
        PinVault.start(const PinVaultConfig(configApis: [
          ConfigApiBlock(id: 'default-tls', url: 'https://$_host:8091/', renewalUrl: 'https://$_host:8093/'),
        ])),
        PinVaultErrorCode.invalidConfig,
        "renewalUrl: a release build takes it only from the app's native security file",
      ));

  // Dart repeats the default path: equal to the effective value, so accepted.
  await _check('signed config from the file', () async {
    final result = await PinVault.start(
        PinVaultConfig(configApis: [_signed(configEndpoint: 'api/v1/certificate-config')]));
    if (result is! InitResultReady) throw StateError('$result');
    if (!result.nativeSecurityApplied) throw StateError('nativeSecurityApplied is false');
    return 'v${result.version}';
  });

  await _check('pinned fetch', () async {
    final response = await PinVault.fetch('https://$_host:$_pinned/');
    if (response.status != 200) throw StateError('status ${response.status}');
    return response.status;
  });

  await _check('fetch refuses the client\'s own headers', () => _refused(
        PinVault.fetch('https://$_host:$_pinned/', const PinVaultRequestInit(headers: {'Host': 'other.example'})),
        PinVaultErrorCode.invalidArgument,
        'set by the HTTP client',
      ));

  await _check('unpinned certificate refused', () => _refused(
        PinVault.fetch('https://$_host:$_unpinned/'),
        PinVaultErrorCode.fetch,
        'Certificate pinning failure',
      ));

  // The file gives this block allowUnsigned and the manifest acknowledges it:
  // the start is not refused. The demo-server serves its unsigned config only
  // under a query (`?signed=false`), which neither the file's `configEndpoint`
  // nor Dart can name in a release build, so the fetch itself is not expected
  // to succeed here: the check is that the relaxation is not what stops it.
  await _check('an acknowledged relaxation of the file is kept', () async {
    final result = await PinVault.start(const PinVaultConfig(configApis: [
      ConfigApiBlock(id: 'unsigned-tls', url: 'https://$_host:8091/'),
    ]));
    final text = switch (result) {
      InitResultReady r => 'ready v${r.version}',
      InitResultFailed f => 'failed after the config check: ${f.reason} ${f.exception?.message ?? ''}',
    };
    if (text.toLowerCase().contains('relax') || text.contains('allowUnsigned')) throw StateError(text);
    return text;
  });

  final done = 'PVRC DONE $_passed/$_total';
  _lines.add(done);
  // ignore: avoid_print
  print(done);
}

void main() {
  runApp(const _App());
  _acknowledged ? _run() : _runUnacknowledged();
}

class _App extends StatefulWidget {
  const _App();

  @override
  State<_App> createState() => _AppState();
}

class _AppState extends State<_App> {
  @override
  void initState() {
    super.initState();
    Stream<void>.periodic(const Duration(milliseconds: 500)).listen((_) {
      if (mounted) setState(() {});
    });
  }

  @override
  Widget build(BuildContext context) => MaterialApp(
        home: Scaffold(
          appBar: AppBar(title: const Text('PinVault release check')),
          body: ListView(padding: const EdgeInsets.all(12), children: [for (final l in _lines) Text(l)]),
        ),
      );
}
