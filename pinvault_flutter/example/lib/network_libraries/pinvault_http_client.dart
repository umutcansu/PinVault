// package:http over PinVault: every request goes through `PinVault.fetch`, so
// the native pinned client checks the pins, adds the attestation token and
// recovers from a pin change. Copy this file into your app (it is the code the
// README shows); the plugin itself does not depend on package:http.
//
//   final client = PinVaultHttpClient();
//   final response = await client.get(Uri.parse('https://api.example.com/v1/me'));
//
// Limits: the whole body is held in memory (≤ 10 MiB each way by default,
// `maxResponseBytes` up to 50 MiB); repeated response headers arrive joined
// with ", "; `followRedirects` / `maxRedirects` are not used — the native
// client follows same-origin redirects and never an https → http one.
import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:pinvault_flutter/pinvault_flutter.dart';

class PinVaultHttpClient extends http.BaseClient {
  PinVaultHttpClient({this.timeout, this.maxResponseBytes});

  /// Whole-call timeout (default: the native client's).
  final Duration? timeout;

  /// Larger responses are refused (native default 10 MiB, at most 50 MiB).
  final int? maxResponseBytes;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    final body = await request.finalize().toBytes();
    final headers = Map.of(request.headers)
      // package:http adds Content-Length; the native client refuses it as a caller header.
      ..removeWhere((name, _) => name.toLowerCase() == 'content-length');

    final PinVaultResponse response;
    try {
      response = await PinVault.fetch(
        request.url.toString(),
        PinVaultRequestInit(
          method: HttpMethod.values.firstWhere(
            (m) => m.wire == request.method.toUpperCase(),
            orElse: () => throw http.ClientException('${request.method} is not supported by PinVault.fetch', request.url),
          ),
          headers: headers,
          body: body.isEmpty ? null : base64Encode(body),
          bodyEncoding: body.isEmpty ? null : ContentEncoding.base64,
          responseEncoding: ContentEncoding.base64,
          timeoutMs: timeout?.inMilliseconds,
          maxResponseBytes: maxResponseBytes,
        ),
      );
    } on PinVaultError catch (e) {
      // Pin mismatch, not started, refused host, timeout: nothing went out unpinned.
      throw http.ClientException('PinVault: ${e.code.wire}: ${e.message}', request.url);
    }

    final bytes = base64Decode(response.body);
    return http.StreamedResponse(
      Stream.value(bytes),
      response.status,
      contentLength: bytes.length,
      request: request,
      headers: response.headers,
    );
  }
}
