// Dio over PinVault: every request goes through `PinVault.fetch`, so the
// native pinned client checks the pins, adds the attestation token and
// recovers from a pin change. Copy this file into your app (it is the code the
// README shows); the plugin itself does not depend on dio.
//
//   final dio = Dio()..httpClientAdapter = PinVaultDioAdapter();
//
// Limits: the whole body is held in memory (≤ 10 MiB each way by default,
// `maxResponseBytes` up to 50 MiB); no upload or download progress; repeated
// response headers arrive joined with ", " (Set-Cookie included); dio's
// `followRedirects` / `maxRedirects` are not used — the native client follows
// same-origin redirects and never an https → http one.
import 'dart:convert';
import 'dart:typed_data';

import 'package:dio/dio.dart';
import 'package:pinvault_flutter/pinvault_flutter.dart';

class PinVaultDioAdapter implements HttpClientAdapter {
  PinVaultDioAdapter({this.maxResponseBytes});

  /// Larger responses are refused (native default 10 MiB, at most 50 MiB).
  final int? maxResponseBytes;

  @override
  Future<ResponseBody> fetch(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
    Future<void>? cancelFuture, // dio stops waiting on cancel; the native call runs to its end
  ) async {
    final body = requestStream == null
        ? Uint8List(0)
        : (await requestStream.fold<BytesBuilder>(BytesBuilder(copy: false), (b, chunk) => b..add(chunk))).takeBytes();
    final headers = <String, String>{};
    options.headers.forEach((name, value) {
      // dio sets Content-Length itself; the native client refuses it as a caller header.
      if (value != null && name.toLowerCase() != Headers.contentLengthHeader) headers[name] = '$value';
    });
    final timeouts = [options.connectTimeout, options.sendTimeout, options.receiveTimeout].whereType<Duration>();

    final PinVaultResponse response;
    try {
      response = await PinVault.fetch(
        options.uri.toString(),
        PinVaultRequestInit(
          method: _method(options.method),
          headers: headers,
          body: body.isEmpty ? null : base64Encode(body),
          bodyEncoding: body.isEmpty ? null : ContentEncoding.base64,
          responseEncoding: ContentEncoding.base64,
          timeoutMs: timeouts.isEmpty
              ? null
              : timeouts.fold<Duration>(Duration.zero, (a, b) => a + b).inMilliseconds,
          maxResponseBytes: maxResponseBytes,
        ),
      );
    } on PinVaultError catch (e, stackTrace) {
      // Pin mismatch, not started, refused host, timeout: nothing went out unpinned.
      throw DioException.connectionError(
        requestOptions: options,
        reason: e.message,
        error: e,
      ).copyWith(stackTrace: stackTrace);
    }

    return ResponseBody.fromBytes(
      base64Decode(response.body),
      response.status,
      headers: response.headers.map((name, value) => MapEntry(name, [value])),
    );
  }

  @override
  void close({bool force = false}) {}

  static HttpMethod _method(String method) => HttpMethod.values.firstWhere(
        (m) => m.wire == method.toUpperCase(),
        orElse: () => throw ArgumentError.value(method, 'method', 'not supported by PinVault.fetch'),
      );
}
