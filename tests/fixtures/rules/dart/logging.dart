// Test cases for src/zazil/rules/dart/logging.yaml.
import 'dart:developer' as developer;
import 'package:dio/dio.dart';
import 'package:flutter/foundation.dart';

void login(String user, String password, String accessToken, Dio dio) {
  // ruleid: zazil.dart.sensitive-data-logged
  print('password: $password');
  // ruleid: zazil.dart.sensitive-data-logged
  debugPrint('Got token ${accessToken}');
  // ruleid: zazil.dart.sensitive-data-logged
  developer.log('auth ' + accessToken);
  // ok: zazil.dart.sensitive-data-logged
  print('Login attempt for $user');
  // ok: zazil.dart.sensitive-data-logged
  print('Wrong password');
  if (kDebugMode) {
    // ok: zazil.dart.sensitive-data-logged
    debugPrint('token $accessToken');
  }

  // ruleid: zazil.dart.dio-log-interceptor
  dio.interceptors.add(LogInterceptor(requestBody: true, responseBody: true));
  if (kDebugMode) {
    // ok: zazil.dart.dio-log-interceptor
    dio.interceptors.add(LogInterceptor());
  }
}

class SensitiveLogger {
  String formatLogin({required String user, required String password}) => 'AUTH user=$user password=$password';

  void logLogin(String user, String password) {
    final line = formatLogin(user: user, password: password);
    // ruleid: zazil.dart.sensitive-data-logged
    developer.log(line, name: 'auth');
    // ok: zazil.dart.sensitive-data-logged
    print('password length: ${password.length}');
  }
}
