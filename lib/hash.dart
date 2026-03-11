import 'dart:typed_data';
import 'package:crypto/crypto.dart';

Uint8List createHash256(Uint8List message) {
  return Uint8List.fromList(sha256.convert(message).bytes);
}

Uint8List createHash384(Uint8List message) {
  return Uint8List.fromList(sha384.convert(message).bytes);
}

/// Computes HMAC-SHA256
Uint8List hmacSha256(Uint8List key, Uint8List data) {
  var hmac = Hmac(sha256, key);
  return Uint8List.fromList(hmac.convert(data).bytes);
}

/// Computes HMAC-SHA256
Uint8List hmacSha384(Uint8List key, Uint8List data) {
  var hmac = Hmac(sha384, key);
  return Uint8List.fromList(hmac.convert(data).bytes);
}
