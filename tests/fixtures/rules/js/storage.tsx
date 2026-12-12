// Test cases for src/zazil/rules/js/storage.yaml.
import AsyncStorage from '@react-native-async-storage/async-storage';
import Clipboard from '@react-native-clipboard/clipboard';
import { Preferences } from '@capacitor/preferences';
import { MMKV } from 'react-native-mmkv';

export async function asyncStorageCases(token: string, password: string, theme: string, user: object) {
  // ruleid: zazil.js.async-storage-sensitive-data
  await AsyncStorage.setItem('auth_token', token);
  // ruleid: zazil.js.async-storage-sensitive-data
  await AsyncStorage.setItem(USER_KEY, password);
  // ruleid: zazil.js.async-storage-sensitive-data
  await AsyncStorage.setItem('@session', JSON.stringify({ refreshToken: token }));
  // ruleid: zazil.js.async-storage-sensitive-data
  await AsyncStorage.multiSet([['theme', theme], ['jwt', token]]);
  // ok: zazil.js.async-storage-sensitive-data
  await AsyncStorage.setItem('theme', theme);
  // ok: zazil.js.async-storage-sensitive-data
  await AsyncStorage.setItem('token_type', 'bearer');
  // ok: zazil.js.async-storage-sensitive-data
  await AsyncStorage.setItem('profile', JSON.stringify(user));
}

export async function webStorageCases(token: string, lang: string) {
  // ruleid: zazil.js.web-storage-sensitive-data
  localStorage.setItem('access_token', token);
  // ruleid: zazil.js.web-storage-sensitive-data
  window.localStorage.setItem('user', token);
  // ruleid: zazil.js.web-storage-sensitive-data
  await Preferences.set({ key: 'authToken', value: token });
  // ok: zazil.js.web-storage-sensitive-data
  localStorage.setItem('lang', lang);
  // ok: zazil.js.web-storage-sensitive-data
  localStorage.setItem('session_mode', 'guest');
  // ok: zazil.js.web-storage-sensitive-data
  await Preferences.set({ key: 'onboarding', value: 'done' });
}

export function mmkvCases(key: string) {
  // ruleid: zazil.js.mmkv-unencrypted
  const cache = new MMKV();
  // ruleid: zazil.js.mmkv-unencrypted
  const vault = new MMKV({ id: 'vault' });
  // ok: zazil.js.mmkv-unencrypted
  const safe = new MMKV({ id: 'vault', encryptionKey: key });
  // ruleid: zazil.js.mmkv-unencrypted
  const v4 = createMMKV({ id: 'user' });
}

export function clipboardCases(password: string, username: string, user: { apiKey: string }) {
  // ruleid: zazil.js.clipboard-sensitive-data
  Clipboard.setString(password);
  // ruleid: zazil.js.clipboard-sensitive-data
  Clipboard.setString(user.apiKey);
  // ok: zazil.js.clipboard-sensitive-data
  Clipboard.setString(username);
}
