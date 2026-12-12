// Test cases for src/zazil/rules/dart/webview.yaml.
import 'package:flutter_inappwebview/flutter_inappwebview.dart';
import 'package:webview_flutter/webview_flutter.dart';

void setup(WebViewController controller, String message) {
  controller
    // ruleid: zazil.dart.webview-javascript-enabled
    ..setJavaScriptMode(JavaScriptMode.unrestricted)
    // ruleid: zazil.dart.webview-javascript-bridge
    ..addJavaScriptChannel('Bridge', onMessageReceived: (m) {});
  // ok: zazil.dart.webview-javascript-enabled
  controller.setJavaScriptMode(JavaScriptMode.disabled);
  // ruleid: zazil.dart.webview-load-html-interpolated
  controller.loadHtmlString('<p>$message</p>');
  // ok: zazil.dart.webview-load-html-interpolated
  controller.loadHtmlString('<p>static</p>');
}

final settings = InAppWebViewSettings(
  // ruleid: zazil.dart.webview-file-access
  allowFileAccessFromFileURLs: true,
  // ruleid: zazil.dart.webview-file-access
  allowUniversalAccessFromFileURLs: true,
  // ok: zazil.dart.webview-file-access
  allowFileAccess: false,
);
