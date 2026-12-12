// Test cases for src/zazil/rules/js/logging.yaml.
import { applyMiddleware, createStore } from 'redux';
import logger, { createLogger } from 'redux-logger';

export function logCases(token: string, password: string, user: { accessToken: string }, tokenExpiry: number) {
  // ruleid: zazil.js.sensitive-data-logged
  console.log('Login ok, token:', token);
  // ruleid: zazil.js.sensitive-data-logged
  console.log(`password=${password}`);
  // ruleid: zazil.js.sensitive-data-logged
  console.debug(user.accessToken);
  // ok: zazil.js.sensitive-data-logged
  console.log('token expires in', tokenExpiry);
  // ok: zazil.js.sensitive-data-logged
  console.log('has token', !!token);
  if (__DEV__) {
    // ok: zazil.js.sensitive-data-logged
    console.log('dev token', token);
  }
  // ok: zazil.js.sensitive-data-logged
  console.log('token prefix', token.slice(0, 4));
}

// ruleid: zazil.js.http-logger-in-release
export const store = createStore(reducer, applyMiddleware(thunk, createLogger()));
// ok: zazil.js.http-logger-in-release
export const devStore = createStore(reducer, __DEV__ ? applyMiddleware(createLogger()) : undefined);

function appLogger(context: string) {
  // ok: zazil.js.http-logger-in-release
  return analytics.createLogger(context);
}
