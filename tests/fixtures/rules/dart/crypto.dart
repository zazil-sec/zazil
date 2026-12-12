// Test cases for src/zazil/rules/dart/crypto.yaml.
import 'dart:convert';
import 'dart:math';
import 'package:crypto/crypto.dart';
import 'package:encrypt/encrypt.dart';

class HardcodedCrypto {
  // ruleid: zazil.dart.hardcoded-crypto-key
  static final Key key = Key.fromUtf8('DVMA_hardcoded16');
  // ruleid: zazil.dart.static-iv
  static final IV staticIv = IV.fromUtf8('DVMA_static_iv16');
  // ruleid: zazil.dart.broken-cipher
  static final Encrypter ecb = Encrypter(AES(key, mode: AESMode.ecb));
  // ok: zazil.dart.broken-cipher
  static final Encrypter gcm = Encrypter(AES(key, mode: AESMode.gcm));
}

void ivs(String stored) {
  // ruleid: zazil.dart.static-iv
  final zero = IV.fromLength(16);
  // ok: zazil.dart.static-iv
  final random = IV.fromSecureRandom(16);
  // ok: zazil.dart.hardcoded-crypto-key
  final fromStore = Key.fromBase64(stored);
}

String hashes(String password, List<int> data) {
  // ruleid: zazil.dart.weak-hash
  final a = md5.convert(utf8.encode(password)).toString();
  // ruleid: zazil.dart.weak-hash
  final b = sha1.convert(data).toString();
  // ok: zazil.dart.weak-hash
  final c = sha256.convert(data).toString();
  return a + b + c;
}

String generateResetToken() {
  // ruleid: zazil.dart.insecure-random
  final rnd = Random();
  return List.generate(6, (_) => rnd.nextInt(10)).join();
}

int rollDice() {
  // ok: zazil.dart.insecure-random
  return Random().nextInt(6) + 1;
}

String newSalt() {
  // ok: zazil.dart.insecure-random
  final rnd = Random.secure();
  return base64Encode(List.generate(16, (_) => rnd.nextInt(256)));
}

class InsecureResetToken {
  static int _counter = 1000;
  static String issue() {
    // ruleid: zazil.dart.insecure-random
    final rng = Random(_counter++);
    return rng.nextInt(1000000).toString();
  }
}
