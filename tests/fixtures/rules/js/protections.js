// Test cases for src/zazil/rules/js/protections.yaml.
import JailMonkey from 'jail-monkey';
import { initializeSslPinning } from 'react-native-ssl-public-key-pinning';
import * as ScreenCapture from 'expo-screen-capture';

export async function setup() {
  // ruleid: zazil.js.protection.certificate-pinning
  await initializeSslPinning({ 'api.example.com': { includeSubdomains: true, publicKeyHashes: ['a', 'b'] } });
  // ruleid: zazil.js.protection.screenshot-prevention
  await ScreenCapture.preventScreenCaptureAsync();
  // ruleid: zazil.js.protection.root-detection
  if (JailMonkey.isJailBroken()) {
    exitApp();
  }
}
