// Test cases for src/zazil/rules/dart/network.yaml.
// "ruleid: X" means the next line must match rule X; "ok: X" means it must not.
import 'dart:io';
import 'package:dio/dio.dart';
import 'package:dio/io.dart';

void trustAll() {
  // ruleid: zazil.dart.tls-trust-all-certificates
  final client = HttpClient()..badCertificateCallback = (cert, host, port) => true;
  final c2 = HttpClient();
  // ruleid: zazil.dart.tls-trust-all-certificates
  c2.badCertificateCallback = (X509Certificate cert, String host, int port) {
    return true;
  };
  final dio = Dio();
  // ruleid: zazil.dart.tls-trust-all-certificates
  dio.httpClientAdapter = IOHttpClientAdapter(validateCertificate: (cert, host, port) => true);
  // ok: zazil.dart.tls-trust-all-certificates
  c2.badCertificateCallback = (cert, host, port) => sha256Of(cert) == pinnedFingerprint;
}

const localDev = 'http://10.0.2.2:8080/api';

void urls(String path) {
  // ruleid: zazil.dart.cleartext-http-url
  final a = Uri.parse('http://api.example.com/login');
  // ruleid: zazil.dart.cleartext-http-url
  final o = BaseOptions(baseUrl: "http://api.example.com/v1/$path");
  // ok: zazil.dart.cleartext-http-url
  final b = Uri.parse('https://api.example.com/login');
  // ok: zazil.dart.cleartext-http-url
  final c = Uri.parse('http://localhost:8080/health');
  // ok: zazil.dart.cleartext-http-url
  final ns = 'http://schemas.android.com/apk/res/android';
  // see http://docs.example.com (comments are not code)
}

class ModelUpdater {
  // ruleid: zazil.dart.cleartext-http-url
  static const String updateUrl = 'http://updates.example.com/model.bin';
}

class AcceptAllTrust {
  // ruleid: zazil.dart.tls-trust-all-certificates
  static bool acceptAny(X509Certificate cert, String host, int port) => true;

  static HttpClient insecureClient() {
    final client = HttpClient();
    client.badCertificateCallback = acceptAny;
    return client;
  }
}

bool isCleartext(String url) {
  // ok: zazil.dart.cleartext-http-url
  return url.startsWith('http://');
}
