// Test cases for src/zazil/rules/dart/protections.yaml.
import 'dart:io';
import 'package:flutter_jailbreak_detection/flutter_jailbreak_detection.dart';
import 'package:flutter_windowmanager/flutter_windowmanager.dart';

Future<HttpClient> pinnedClient(List<int> pem) async {
  // ruleid: zazil.dart.protection.certificate-pinning
  final context = SecurityContext(withTrustedRoots: false);
  // ruleid: zazil.dart.protection.certificate-pinning
  context.setTrustedCertificatesBytes(pem);
  return HttpClient(context: context);
}

Future<void> harden() async {
  // ruleid: zazil.dart.protection.screenshot-prevention
  await FlutterWindowManager.addFlags(FlutterWindowManager.FLAG_SECURE);
  // ruleid: zazil.dart.protection.root-detection
  final rooted = await FlutterJailbreakDetection.jailbroken;
}
