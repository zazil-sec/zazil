// Test cases for src/zazil/rules/hybrid/expo.yaml (same keys as in app.json).
export default {
  name: 'vulnerable',
  android: {
    package: 'com.example.expo',
    // ruleid: zazil.hybrid.expo-allow-backup
    allowBackup: true,
  },
  ios: {
    bundleIdentifier: 'com.example.expo',
    infoPlist: {
      // ruleid: zazil.hybrid.expo-ats-arbitrary-loads
      NSAppTransportSecurity: { NSAllowsArbitraryLoads: true },
    },
  },
  plugins: [
    // ruleid: zazil.hybrid.expo-cleartext-traffic
    ['expo-build-properties', { android: { usesCleartextTraffic: true } }],
  ],
};
