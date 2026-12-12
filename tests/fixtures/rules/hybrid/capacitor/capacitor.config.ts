import type { CapacitorConfig } from '@capacitor/cli';

const config: CapacitorConfig = {
  appId: 'com.example.vulnerable',
  appName: 'Vulnerable',
  webDir: 'www',
  server: {
    // ruleid: zazil.hybrid.capacitor-remote-server-url
    url: 'http://app.insecure-bank.com',
    // ruleid: zazil.hybrid.capacitor-cleartext
    cleartext: true,
    // ruleid: zazil.hybrid.capacitor-allow-navigation-wildcard
    allowNavigation: ['*'],
  },
  android: {
    // ruleid: zazil.hybrid.capacitor-mixed-content
    allowMixedContent: true,
    // ruleid: zazil.hybrid.capacitor-webview-debugging
    webContentsDebuggingEnabled: true,
  },
};

export default config;
