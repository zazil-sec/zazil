// Test cases for src/zazil/rules/js/network.yaml.
import axios from 'axios';
import https from 'https';
import { HTTP } from '@awesome-cordova-plugins/http/ngx';

export async function tlsCases(url) {
  // ruleid: zazil.js.tls-validation-disabled
  const agent = new https.Agent({ rejectUnauthorized: false });
  // ruleid: zazil.js.tls-validation-disabled
  await HTTP.setServerTrustMode('nocheck');
  // ok: zazil.js.tls-validation-disabled
  await HTTP.setServerTrustMode('pinned');
  // ok: zazil.js.tls-validation-disabled
  const strict = new https.Agent({ rejectUnauthorized: true });
  // ruleid: zazil.js.tls-validation-disabled
  cordova.plugin.http.setServerTrustMode('nocheck', () => {}, () => {});
}

export function httpCases(id) {
  // ruleid: zazil.js.cleartext-http-url
  const api = axios.create({ baseURL: 'http://api.insecure-bank.com/v1' });
  // ruleid: zazil.js.cleartext-http-url
  fetch(`http://api.insecure-bank.com/users/${id}`);
  // ruleid: zazil.js.cleartext-http-url
  const LOGIN_URL = "http://login.insecure-bank.com";
  // ok: zazil.js.cleartext-http-url
  const secure = axios.create({ baseURL: 'https://api.insecure-bank.com/v1' });
  // ok: zazil.js.cleartext-http-url
  const dev = 'http://10.0.2.2:8080';
  // ok: zazil.js.cleartext-http-url
  const local = 'http://localhost:3000/api';
  // ok: zazil.js.cleartext-http-url
  const ns = 'http://www.w3.org/2000/svg';
  // ok: zazil.js.cleartext-http-url
  const text = 'Visit our site';
}

export function parse(path) {
  // ok: zazil.js.cleartext-http-url
  return new URL(path, 'http://throwaway.com');
}
