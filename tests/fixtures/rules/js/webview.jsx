// Test cases for src/zazil/rules/js/webview.yaml.
import React from 'react';
import { WebView } from 'react-native-webview';

export function Cases({ uri, name, data }) {
  return (
    <>
      {/* ruleid: zazil.js.webview-file-access */}
      <WebView source={{ uri }} allowFileAccess allowFileAccessFromFileURLs={true} />
      {/* ruleid: zazil.js.webview-file-access */}
      <WebView source={{ uri }} allowUniversalAccessFromFileURLs />
      {/* ok: zazil.js.webview-file-access */}
      <WebView source={{ uri }} allowFileAccess />
      {/* ruleid: zazil.js.webview-origin-wildcard */}
      <WebView source={{ uri }} originWhitelist={['*']} />
      {/* ok: zazil.js.webview-origin-wildcard */}
      <WebView source={{ uri }} originWhitelist={['https://app.example.com']} />
      {/* ruleid: zazil.js.webview-mixed-content */}
      <WebView source={{ uri }} mixedContentMode="always" />
      {/* ok: zazil.js.webview-mixed-content */}
      <WebView source={{ uri }} mixedContentMode="never" />
      {/* ruleid: zazil.js.webview-debugging-enabled */}
      <WebView source={{ uri }} webviewDebuggingEnabled />
      {/* ok: zazil.js.webview-debugging-enabled */}
      <WebView source={{ uri }} webviewDebuggingEnabled={__DEV__} />
      {/* ruleid: zazil.js.webview-javascript-bridge */}
      <WebView source={{ uri }} onMessage={(e) => handle(e.nativeEvent.data)} />
      {/* ruleid: zazil.js.webview-load-html-interpolated */}
      <WebView source={{ html: `<h1>Hello ${name}</h1>` }} />
      {/* ok: zazil.js.webview-load-html-interpolated */}
      <WebView source={{ html: `<h1>Hello ${escape(name)}</h1>` }} />
      {/* ok: zazil.js.webview-load-html-interpolated */}
      <WebView source={{ html: '<h1>Hello</h1>' }} />
    </>
  );
}

export function inject(ref, data) {
  // ruleid: zazil.js.webview-load-html-interpolated
  ref.current.injectJavaScript(`window.render(${data.title}); true;`);
  // ok: zazil.js.webview-load-html-interpolated
  ref.current.injectJavaScript(`window.render(${JSON.stringify(data)}); true;`);
}
