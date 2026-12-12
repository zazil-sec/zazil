// Test cases for src/zazil/rules/js/crypto.yaml, code.yaml and auth.yaml.
import CryptoJS from 'crypto-js';
import crypto from 'react-native-quick-crypto';
import * as LocalAuthentication from 'expo-local-authentication';

const SECRET = 'my-super-secret-key';

export function keys(data: string, key: string) {
  // ruleid: zazil.js.hardcoded-crypto-key
  const a = CryptoJS.AES.encrypt(data, 'my-super-secret-key');
  // ruleid: zazil.js.hardcoded-crypto-key
  const b = CryptoJS.AES.decrypt(data, SECRET);
  // ruleid: zazil.js.hardcoded-crypto-key
  const c = CryptoJS.AES.encrypt(data, CryptoJS.enc.Utf8.parse('0123456789abcdef'));
  // ok: zazil.js.hardcoded-crypto-key
  const d = CryptoJS.AES.encrypt(data, key);
  // ruleid: zazil.js.static-iv
  const e = CryptoJS.AES.encrypt(data, key, { iv: CryptoJS.enc.Utf8.parse('0000000000000000') });
  // ok: zazil.js.static-iv
  const f = CryptoJS.AES.encrypt(data, key, { iv: CryptoJS.lib.WordArray.random(16) });
  // ruleid: zazil.js.static-iv
  const g = crypto.createCipheriv('aes-256-cbc', key, Buffer.alloc(16));
}

export function hashes(data: string, key: string) {
  // ruleid: zazil.js.weak-hash
  const h1 = CryptoJS.MD5(data).toString();
  // ruleid: zazil.js.weak-hash
  const h2 = crypto.createHash('sha1').update(data).digest('hex');
  // ok: zazil.js.weak-hash
  const h3 = CryptoJS.SHA256(data).toString();
  // ruleid: zazil.js.broken-cipher
  const e1 = CryptoJS.AES.encrypt(data, key, { mode: CryptoJS.mode.ECB });
  // ruleid: zazil.js.broken-cipher
  const e2 = CryptoJS.TripleDES.encrypt(data, key);
  // ruleid: zazil.js.broken-cipher
  const e3 = crypto.createCipheriv('aes-128-ecb', key, null);
  // ok: zazil.js.broken-cipher
  const e4 = crypto.createCipheriv('aes-256-gcm', key, iv);
}

export function generateToken() {
  // ruleid: zazil.js.insecure-random
  return Math.random().toString(36).slice(2);
}

export function shuffle<T>(items: T[]) {
  // ok: zazil.js.insecure-random
  return items.sort(() => Math.random() - 0.5);
}

// ruleid: zazil.js.insecure-random
const sessionId = Math.floor(Math.random() * 1e9).toString();

export function sql(tx: any, name: string, limit: number) {
  // ruleid: zazil.js.sql-injection
  tx.executeSql(`SELECT * FROM users WHERE name = '${name}'`);
  // ruleid: zazil.js.sql-injection
  db.execAsync("DELETE FROM notes WHERE id = " + name);
  // ok: zazil.js.sql-injection
  tx.executeSql('SELECT * FROM users WHERE name = ?', [name]);
  // ok: zazil.js.sql-injection
  logger.get(`user ${name}`);
}

export function dynamic(response: string, el: HTMLElement, html: string, sanitizer: any) {
  // ruleid: zazil.js.dynamic-code-execution
  const config = eval('(' + response + ')');
  // ruleid: zazil.js.dynamic-code-execution
  el.innerHTML = html;
  // ok: zazil.js.dynamic-code-execution
  el.innerHTML = '<b>static</b>';
  // ok: zazil.js.dynamic-code-execution
  el.innerHTML = DOMPurify.sanitize(html);
  // ruleid: zazil.js.dynamic-code-execution
  const trusted = sanitizer.bypassSecurityTrustHtml(html);
  // ok: zazil.js.dynamic-code-execution
  setTimeout(() => refresh(), 1000);
  // ok: zazil.js.dynamic-code-execution
  setTimeout(refresh, 1000);
}

export async function bio() {
  // ruleid: zazil.js.biometric-not-crypto-bound
  const { success } = await LocalAuthentication.authenticateAsync({ promptMessage: 'Unlock' });
  // ruleid: zazil.js.biometric-not-crypto-bound
  const { success: ok } = await rnBiometrics.simplePrompt({ promptMessage: 'Confirm' });
}
