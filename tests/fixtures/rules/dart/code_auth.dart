// Test cases for src/zazil/rules/dart/code.yaml and auth.yaml.
import 'package:local_auth/local_auth.dart';
import 'package:sqflite/sqflite.dart';

Future<void> queries(Database db, String name, String id, String table, String owner) async {
  // ruleid: zazil.dart.sql-injection
  await db.rawQuery("SELECT * FROM users WHERE name = '$name'");
  // ruleid: zazil.dart.sql-injection
  await db.rawQuery('SELECT * FROM t WHERE id = ' + id);
  // ruleid: zazil.dart.sql-injection
  await db.execute('DELETE FROM notes WHERE id = ${id}');
  // ruleid: zazil.dart.sql-injection
  await db.query('users', where: "name = '$name'");
  // ok: zazil.dart.sql-injection
  await db.rawQuery('SELECT * FROM users WHERE name = ?', [name]);
  // ok: zazil.dart.sql-injection
  await db.query('users', where: 'name = ?', whereArgs: [name]);
  // ok: zazil.dart.sql-injection
  await db.execute('CREATE TABLE secrets(name TEXT, value TEXT)');
  // ok: zazil.dart.sql-injection
  await db.execute('CREATE TABLE $table(key TEXT PRIMARY KEY, value TEXT)');
  // ruleid: zazil.dart.sql-injection
  await db.rawQuery('SELECT * FROM $table WHERE owner = $owner');
}

Future<bool> unlock() async {
  final auth = LocalAuthentication();
  // ruleid: zazil.dart.biometric-not-crypto-bound
  return auth.authenticate(localizedReason: 'Unlock your vault');
}
