// Test cases for src/zazil/rules/js/deeplinks.yaml.
import React, { useEffect } from 'react';
import { Linking } from 'react-native';
import { WebView } from 'react-native-webview';
import { App } from '@capacitor/app';

export function linkCases(navigation: any) {
  Linking.addEventListener('url', ({ url }) => {
    const target = new URL(url).searchParams.get('next');
    // ruleid: zazil.js.deeplink-url-to-sensitive-sink
    Linking.openURL(target);
  });
  Linking.addEventListener('url', (event) => {
    // ok: zazil.js.deeplink-url-to-sensitive-sink
    navigation.navigate('Home');
    // ruleid: zazil.js.deeplink-url-to-sensitive-sink
    fetch(event.url + '/api', { headers: { Authorization: token } });
  });
}

export async function initial() {
  const url = await Linking.getInitialURL();
  // ruleid: zazil.js.deeplink-url-to-sensitive-sink
  window.location.href = url;
  // ok: zazil.js.deeplink-url-to-sensitive-sink
  Linking.openURL('https://example.com/help');
}

export function capacitor() {
  App.addListener('appUrlOpen', (event) => {
    const slug = event.url.split('.app').pop();
    // ruleid: zazil.js.deeplink-url-to-sensitive-sink
    window.open(slug);
  });
}

export function BrowserScreen({ route }: any) {
  const { uri } = route.params;
  // ruleid: zazil.js.deeplink-url-to-sensitive-sink
  return <WebView source={{ uri }} />;
}

export function SafeScreen({ route }: any) {
  const page = isAllowedPage(route.params.page) ? route.params.page : 'home';
  // ok: zazil.js.deeplink-url-to-sensitive-sink
  return <WebView source={{ uri: 'https://app.example.com/' + 'static' }} />;
}
