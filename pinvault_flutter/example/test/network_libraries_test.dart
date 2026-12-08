// The Dio adapter and the package:http client hand every request to
// PinVault.fetch and turn its answer (or refusal) back into the library's own
// types. The native side is mocked here; the pins themselves are checked on a
// device by integration_test/network_libraries_test.dart.
import 'dart:convert';

import 'package:dio/dio.dart';
import 'package:example/network_libraries/pinvault_dio_adapter.dart';
import 'package:example/network_libraries/pinvault_http_client.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:pinvault_flutter/pinvault_flutter.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  late List<Map<dynamic, dynamic>> sent;
  late Object? Function(Map<dynamic, dynamic> request) answer;

  setUp(() {
    sent = [];
    answer = (_) => {
          'status': 200,
          'url': 'https://api.example.com/v1/me',
          'headers': {'content-type': 'application/json', 'x-two': 'a, b'},
          'body': base64Encode(utf8.encode('{"name":"pinned"}')),
          'bodyEncoding': 'base64',
        };
    messenger.setMockMethodCallHandler(const MethodChannel('pinvault_flutter'), (call) async {
      if (call.method != 'fetch') return null;
      final request = (call.arguments is String ? jsonDecode(call.arguments as String) : call.arguments) as Map;
      sent.add(request);
      final result = answer(request);
      if (result is PlatformException) throw result;
      return result;
    });
  });

  final refusal = PlatformException(
    code: 'E_FETCH',
    message: 'Certificate pinning failure!',
    details: {'exceptionName': 'SSLPeerUnverifiedException', 'exceptionMessage': 'Certificate pinning failure!'},
  );

  group('Dio', () {
    Dio dio() => Dio()..httpClientAdapter = PinVaultDioAdapter();

    test('a GET goes through PinVault.fetch and the JSON comes back', () async {
      final response = await dio().get<Map<String, dynamic>>(
        'https://api.example.com/v1/me',
        options: Options(headers: {'Authorization': 'Bearer t'}),
      );
      expect(response.statusCode, 200);
      expect(response.data, {'name': 'pinned'});
      expect(response.headers.value('content-type'), 'application/json');
      expect(sent.single['url'], 'https://api.example.com/v1/me');
      expect(sent.single['method'], 'GET');
      expect(sent.single['responseEncoding'], 'base64');
      expect((sent.single['headers'] as Map)['Authorization'], 'Bearer t');
      expect(sent.single.containsKey('body'), isFalse);
    });

    test('a POST body is sent as bytes, without a Content-Length header of its own', () async {
      await dio().post<dynamic>('https://api.example.com/v1/items', data: {'a': 1});
      final request = sent.single;
      expect(request['method'], 'POST');
      expect(request['bodyEncoding'], 'base64');
      expect(utf8.decode(base64Decode(request['body'] as String)), '{"a":1}');
      final headers = (request['headers'] as Map).map((k, v) => MapEntry((k as String).toLowerCase(), v));
      expect(headers['content-type'], startsWith('application/json'));
      expect(headers.containsKey('content-length'), isFalse);
    });

    test('a binary response keeps its bytes', () async {
      final bytes = List<int>.generate(256, (i) => i);
      answer = (_) => {'status': 200, 'url': '', 'headers': {}, 'body': base64Encode(bytes), 'bodyEncoding': 'base64'};
      final response = await dio().get<List<int>>(
        'https://api.example.com/blob',
        options: Options(responseType: ResponseType.bytes),
      );
      expect(response.data, bytes);
    });

    test('timeouts become one whole-call timeout', () async {
      final client = dio()
        ..options.connectTimeout = const Duration(seconds: 2)
        ..options.receiveTimeout = const Duration(seconds: 3);
      await client.get<dynamic>('https://api.example.com/v1/me');
      expect(sent.single['timeoutMs'], 5000);
    });

    test('a 4xx is dio\'s own badResponse, not a pin failure', () async {
      answer = (_) => {'status': 404, 'url': '', 'headers': {}, 'body': '', 'bodyEncoding': 'base64'};
      await expectLater(
        dio().get<dynamic>('https://api.example.com/missing'),
        throwsA(isA<DioException>().having((e) => e.type, 'type', DioExceptionType.badResponse)),
      );
    });

    test('a pin refusal is a connection error that keeps the PinVaultError', () async {
      answer = (_) => refusal;
      await expectLater(
        dio().get<dynamic>('https://api.example.com/v1/me'),
        throwsA(isA<DioException>()
            .having((e) => e.type, 'type', DioExceptionType.connectionError)
            .having((e) => e.error, 'error', isA<PinVaultError>().having((p) => p.code, 'code', PinVaultErrorCode.fetch))),
      );
    });
  });

  test('the README lines', () async {
    // Dio: pinvault_dio_adapter.dart
    final dio = Dio()..httpClientAdapter = PinVaultDioAdapter();
    final me = await dio.get<Map<String, dynamic>>('https://api.example.com/v1/me');

    // package:http: pinvault_http_client.dart
    final client = PinVaultHttpClient();
    final response = await client.get(Uri.parse('https://api.example.com/v1/me'));

    expect(me.data, {'name': 'pinned'});
    expect(response.statusCode, 200);
    expect(sent, hasLength(2));
  });

  group('package:http', () {
    test('a GET goes through PinVault.fetch', () async {
      final response = await PinVaultHttpClient().get(
        Uri.parse('https://api.example.com/v1/me'),
        headers: {'Accept': 'application/json'},
      );
      expect(response.statusCode, 200);
      expect(jsonDecode(response.body), {'name': 'pinned'});
      expect(response.headers['x-two'], 'a, b');
      expect(sent.single['method'], 'GET');
      expect((sent.single['headers'] as Map)['Accept'], 'application/json');
      expect(sent.single.containsKey('body'), isFalse);
    });

    test('a POST body is sent as bytes, without a Content-Length header of its own', () async {
      await PinVaultHttpClient(timeout: const Duration(seconds: 4))
          .post(Uri.parse('https://api.example.com/v1/items'), body: 'hello');
      final request = sent.single;
      expect(request['method'], 'POST');
      expect(utf8.decode(base64Decode(request['body'] as String)), 'hello');
      expect(request['timeoutMs'], 4000);
      final names = (request['headers'] as Map).keys.map((k) => (k as String).toLowerCase());
      expect(names, isNot(contains('content-length')));
    });

    test('a pin refusal is a ClientException', () async {
      answer = (_) => refusal;
      await expectLater(
        PinVaultHttpClient().get(Uri.parse('https://api.example.com/v1/me')),
        throwsA(isA<http.ClientException>().having((e) => e.message, 'message', contains('E_FETCH'))),
      );
    });

    test('a method PinVault.fetch has no word for is refused before anything is sent', () async {
      final request = http.Request('TRACE', Uri.parse('https://api.example.com/'));
      await expectLater(PinVaultHttpClient().send(request), throwsA(isA<http.ClientException>()));
      expect(sent, isEmpty);
    });
  });
}
