// Test cases for src/zazil/rules/dart/storage.yaml.
import 'package:flutter/services.dart';
import 'package:hive/hive.dart';
import 'package:path_provider/path_provider.dart';
import 'package:shared_preferences/shared_preferences.dart';

Future<void> prefsCases(String token, String password, ThemeMode mode, String stored) async {
  final prefs = await SharedPreferences.getInstance();
  // ruleid: zazil.dart.shared-preferences-sensitive-data
  await prefs.setString('auth_token', token);
  // ruleid: zazil.dart.shared-preferences-sensitive-data
  await prefs.setString(_kUserKey, password);
  // ruleid: zazil.dart.shared-preferences-sensitive-data
  await prefs.setString(prefsTokenKey(account), stored);
  // ok: zazil.dart.shared-preferences-sensitive-data
  await prefs.setString('theme', mode.name);
  // ok: zazil.dart.shared-preferences-sensitive-data
  await prefs.setString('token_type', 'bearer');
}

Future<void> hiveCases(List<int> key) async {
  // ruleid: zazil.dart.hive-box-unencrypted
  final box = await Hive.openBox('vault');
  // ruleid: zazil.dart.hive-box-unencrypted
  final typed = await Hive.openBox<String>('notes');
  // ok: zazil.dart.hive-box-unencrypted
  final safe = await Hive.openBox('vault', encryptionCipher: HiveAesCipher(key));
  // ok: zazil.dart.hive-box-unencrypted
  final users = await Hive.openBox<User>('users', encryptionCipher: HiveAesCipher(key));
  // ruleid: zazil.dart.hive-box-unencrypted
  final lazy = await Hive.openLazyBox<Map<String, int>>('lazy');
}

Future<void> files() async {
  // ruleid: zazil.dart.external-storage
  final dir = await getExternalStorageDirectory();
  // ok: zazil.dart.external-storage
  final own = await getApplicationSupportDirectory();
}

Future<void> clipboard(String password, String username) async {
  // ruleid: zazil.dart.clipboard-sensitive-data
  await Clipboard.setData(ClipboardData(text: password));
  // ok: zazil.dart.clipboard-sensitive-data
  await Clipboard.setData(ClipboardData(text: username));
}
