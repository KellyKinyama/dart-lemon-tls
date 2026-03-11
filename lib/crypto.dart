import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:dart_lemon_tls/hash.dart';

import 'hkdf.dart';

final TLS_CIPHER_SUITES = {
  // ----------------------
  // TLS 1.3 (RFC 8446)
  // ----------------------
  0x1301: (
    // TLS_AES_128_GCM_SHA256
    tls: 13,
    kex: 'TLS13',
    sig: 'TLS13',
    cipher: 'AES_128_GCM',
    aead: true,
    keylen: 16,
    ivlen: 12,
    hash: 'sha256',
  ),
  0x1302: (
    // TLS_AES_256_GCM_SHA384
    tls: 13,
    kex: 'TLS13',
    sig: 'TLS13',
    cipher: 'AES_256_GCM',
    aead: true,
    keylen: 32,
    ivlen: 12,
    hash: 'sha384',
  ),
  0x1303: (
    // TLS_CHACHA20_POLY1305_SHA256
    tls: 13,
    kex: 'TLS13',
    sig: 'TLS13',
    cipher: 'CHACHA20_POLY1305',
    aead: true,
    keylen: 32,
    ivlen: 12,
    hash: 'sha256',
  ),

  // ----------------------
  // TLS 1.2 AEAD (GCM / CHACHA20)
  // ----------------------
  0xC02F: (
    // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    tls: 12,
    kex: 'ECDHE_RSA',
    sig: 'RSA',
    cipher: 'AES_128_GCM',
    aead: true,
    keylen: 16,
    fixed_ivlen: 4,
    record_ivlen: 8,
    ivlen: 12,
    hash: 'sha256',
  ),
  0xC030: (
    // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    tls: 12,
    kex: 'ECDHE_RSA',
    sig: 'RSA',
    cipher: 'AES_256_GCM',
    aead: true,
    keylen: 32,
    fixed_ivlen: 4,
    record_ivlen: 8,
    ivlen: 12,
    hash: 'sha384',
  ),
  0xC02B: (
    // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    tls: 12,
    kex: 'ECDHE_ECDSA',
    sig: 'ECDSA',
    cipher: 'AES_128_GCM',
    aead: true,
    keylen: 16,
    fixed_ivlen: 4,
    record_ivlen: 8,
    ivlen: 12,
    hash: 'sha256',
  ),
  0xC02C: (
    // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
    tls: 12,
    kex: 'ECDHE_ECDSA',
    sig: 'ECDSA',
    cipher: 'AES_256_GCM',
    aead: true,
    keylen: 32,
    fixed_ivlen: 4,
    record_ivlen: 8,
    ivlen: 12,
    hash: 'sha384',
  ),
  0xCCA8: (
    // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
    tls: 12,
    kex: 'ECDHE_RSA',
    sig: 'RSA',
    cipher: 'CHACHA20_POLY1305',
    aead: true,
    keylen: 32,
    fixed_ivlen: 4,
    record_ivlen: 8,
    ivlen: 12,
    hash: 'sha256',
  ),
  0xCCA9: (
    // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
    tls: 12,
    kex: 'ECDHE_ECDSA',
    sig: 'ECDSA',
    cipher: 'CHACHA20_POLY1305',
    aead: true,
    keylen: 32,
    fixed_ivlen: 4,
    record_ivlen: 8,
    ivlen: 12,
    hash: 'sha256',
  ),
  0xCCAA: (
    // TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256
    tls: 12,
    kex: 'DHE_RSA',
    sig: 'RSA',
    cipher: 'CHACHA20_POLY1305',
    aead: true,
    keylen: 32,
    fixed_ivlen: 4,
    record_ivlen: 8,
    ivlen: 12,
    hash: 'sha256',
  ),
  0x009C: (
    // TLS_RSA_WITH_AES_128_GCM_SHA256
    tls: 12,
    kex: 'RSA',
    sig: 'RSA',
    cipher: 'AES_128_GCM',
    aead: true,
    keylen: 16,
    fixed_ivlen: 4,
    record_ivlen: 8,
    ivlen: 12,
    hash: 'sha256',
  ),
  0x009D: (
    // TLS_RSA_WITH_AES_256_GCM_SHA384
    tls: 12,
    kex: 'RSA',
    sig: 'RSA',
    cipher: 'AES_256_GCM',
    aead: true,
    keylen: 32,
    fixed_ivlen: 4,
    record_ivlen: 8,
    ivlen: 12,
    hash: 'sha384',
  ),

  // ----------------------
  // TLS 1.2 CBC (Legacy)
  // ----------------------
  0xC013: (
    // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
    tls: 12,
    kex: 'ECDHE_RSA',
    sig: 'RSA',
    cipher: 'AES_128_CBC',
    aead: false,
    keylen: 16,
    ivlen: 16,
    mac: 'sha1',
    maclen: 20,
    hash: 'sha256',
  ),
  0xC014: (
    // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
    tls: 12,
    kex: 'ECDHE_RSA',
    sig: 'RSA',
    cipher: 'AES_256_CBC',
    aead: false,
    keylen: 32,
    ivlen: 16,
    mac: 'sha1',
    maclen: 20,
    hash: 'sha256',
  ),
  0x003C: (
    // TLS_RSA_WITH_AES_128_CBC_SHA256
    tls: 12,
    kex: 'RSA',
    sig: 'RSA',
    cipher: 'AES_128_CBC',
    aead: false,
    keylen: 16,
    ivlen: 16,
    mac: 'sha256',
    maclen: 32,
    hash: 'sha256',
  ),
  0x003D: (
    // TLS_RSA_WITH_AES_256_CBC_SHA256
    tls: 12,
    kex: 'RSA',
    sig: 'RSA',
    cipher: 'AES_256_CBC',
    aead: false,
    keylen: 32,
    ivlen: 16,
    mac: 'sha256',
    maclen: 32,
    hash: 'sha256',
  ),
};

// --- Hash helpers: מקבלים מחרוזת ומחזירים פונקציית hash + outputLen ---
(Function, int) getHashFn(crypto.Hash hashName) {
  if (hashName == crypto.sha256) return (createHash256, 32);
  if (hashName == crypto.sha384) return (createHash384, 48);
  throw Exception('Unsupported hash: $hashName');
}

int getHashLen(crypto.Hash hashName) {
  if (hashName == crypto.sha256) return 64;
  if (hashName == crypto.sha384) return 48;
  throw Exception('Unsupported hash: $hashName');
}

// --- HMAC (עם noble) ---
Uint8List hmac(crypto.Hash hashName, keyU8, dataU8) {
  if (hashName == crypto.sha256) return hmacSha256(keyU8, dataU8);
  if (hashName == crypto.sha384) return hmacSha384(keyU8, dataU8);
  // return nobleHmac(hashFn, keyU8, dataU8); // Uint8Array
  throw Exception(hashName);
}

// --- HKDF wrappers (hash כמחרוזת) ---
// function hkdf_extract(hashName, saltU8, ikmU8) {
//   var hashFn = getHashFn(hashName);
//   // extract(hash, ikm, salt?)
//   return hkdf_extract_noble(hashFn, ikmU8, saltU8);
// }
// function hkdf_expand(hashName, prkU8, infoU8, length) {
//   var hashFn = getHashFn(hashName);
//   // expand(hash, prk, info, length)
//   return hkdf_expand_noble(hashFn, prkU8, infoU8, length|0);
// }

// --- TLS 1.3 label builder ---
// function build_hkdf_label(label, context, length) {
//   var prefix = 'tls13 ';
//   var enc = new TextEncoder();
//   var full = enc.encode(prefix + label);
//   var info = new Uint8Array(2 + 1 + full.length + 1 + context.length);

//   // length (2 bytes BE)
//   info[0] = (length >>> 8) & 0xff;
//   info[1] = (length       ) & 0xff;

//   // label
//   info[2] = full.length;
//   info.set(full, 3);

//   // context
//   var ofs = 3 + full.length;
//   info[ofs] = context.length;
//   info.set(context, ofs + 1);

//   return info;
// }

// function hkdf_expand_label(hashName, secret, label, context, length) {
//   var info = build_hkdf_label(label, context, length|0);
//   return hkdf_expand(hashName, secret, info, length|0);
// }

// --- TLS 1.3: derive handshake secrets ---
({
  Uint8List client_handshake_traffic_secret,
  Uint8List handshake_secret,
  Uint8List server_handshake_traffic_secret,
})
derive_handshake_traffic_secrets(
  crypto.Hash hashName,
  Uint8List shared_secret,
  Uint8List transcript,
) {
  var (hashFn, hashLen) = getHashFn(hashName);

  // var hashLen = getHashLen(hashFn);

  var empty = Uint8List(0);
  var zeros = Uint8List(hashLen); // "zeros" כ־salt בגודל hashLen

  // early_secret = HKDF-Extract(zeros, PSK=empty) כשאין PSK
  Uint8List early_secret = hkdfExtract(hashName, empty, salt: zeros);

  // derived_secret = HKDF-Expand-Label(early_secret, "derived", Hash(""), Hash.length)
  Uint8List h_empty = hashFn(empty);
  var derived_secret = hkdfExpandLabel(
    hashName,
    secret: early_secret,
    label: 'derived',
    context: h_empty,
    length: hashLen,
  );

  // handshake_secret = HKDF-Extract(derived_secret, shared_secret)
  var handshake_secret = hkdfExtract(
    hashName,
    derived_secret,
    salt: shared_secret,
  );

  // transcript_hash עד הנקודה הנוכחית

  var transcript_hash = hashFn(transcript);

  // תנועת handshake
  var client_handshake_traffic_secret = hkdfExpandLabel(
    hashName,
    secret: handshake_secret,
    label: 'c hs traffic',
    context: transcript_hash,
    length: hashLen,
  );
  var server_handshake_traffic_secret = hkdfExpandLabel(
    hashName,
    secret: handshake_secret,
    label: 's hs traffic',
    context: transcript_hash,
    length: hashLen,
  );

  return (
    handshake_secret: handshake_secret,
    client_handshake_traffic_secret: client_handshake_traffic_secret,
    server_handshake_traffic_secret: server_handshake_traffic_secret,
  );
}

// --- TLS 1.3: derive application secrets ---
({
  Uint8List client_app_traffic_secret,
  Uint8List master_secret,
  Uint8List server_app_traffic_secret,
})
derive_app_traffic_secrets(
  crypto.Hash hashName,
  Uint8List handshake_secret,
  Uint8List transcript,
) {
  var (hashFn, hashLen) = getHashFn(hashName);

  var empty = Uint8List(0);
  var zeros = Uint8List(hashLen);

  // derived_secret = HKDF-Expand-Label(handshake_secret, "derived", Hash(""), Hash.length)
  Uint8List h_empty = hashFn(empty);
  var derived_secret = hkdfExpandLabel(
    hashName,
    secret: handshake_secret,
    label: 'derived',
    context: h_empty,
    length: hashLen,
  );

  // master_secret = HKDF-Extract(derived_secret, zeros)
  var master_secret = hkdfExtract(hashName, derived_secret, salt: zeros);

  // hash של ה־transcript (עד Finished של ה־server בד"כ)
  var transcript_hash = hashFn(transcript);

  // תנועת application
  var client_app_traffic_secret = hkdfExpandLabel(
    hashName,
    secret: master_secret,
    label: 'c ap traffic',
    context: transcript_hash,
    length: hashLen,
  );
  var server_app_traffic_secret = hkdfExpandLabel(
    hashName,
    secret: master_secret,
    label: 's ap traffic',
    context: transcript_hash,
    length: hashLen,
  );

  return (
    client_app_traffic_secret: client_app_traffic_secret,
    server_app_traffic_secret: server_app_traffic_secret,
    master_secret: master_secret,
  );
}

Uint8List build_cert_verify_tbs(
  crypto.Hash hashName,
  bool isServer,
  Uint8List transcript,
) {
  Uint8List? label;
  if (isServer) {
    label = utf8.encode("TLS 1.3, server CertificateVerify");
  } else {
    label = utf8.encode("TLS 1.3, client CertificateVerify");
  }
  var separator = new Uint8List.fromList([0x00]);
  List<int> padding = List.filled(64, 0x20);

  var (hashFn, _) = getHashFn(hashName);
  Uint8List transcript_hash = hashFn(transcript);

  return concatUint8Arrays([
    Uint8List.fromList(padding),
    label,
    separator,
    transcript_hash,
  ]);
}

/// Assumed helper to concatenate a list of byte arrays.
Uint8List concatUint8Arrays(List<Uint8List> buffers) {
  final totalLength = buffers.fold<int>(0, (sum, buf) => sum + buf.length);
  final result = Uint8List(totalLength);
  int offset = 0;
  for (final buf in buffers) {
    result.setAll(offset, buf);
    offset += buf.length;
  }
  return result;
}

Uint8List get_handshake_finished(
  crypto.Hash hashName,
  Uint8List traffic_secret,
  Uint8List transcript,
) {
  var (hashFn, hashLen) = getHashFn(hashName);

  var empty = Uint8List(0);

  var finished_key = hkdfExpandLabel(
    hashName,
    secret: traffic_secret,
    label: 'finished',
    context: empty,
    length: hashLen,
  );
  var transcript_hash = hashFn(transcript);
  var verify_data = hmac(hashName, finished_key, transcript_hash);

  return verify_data;
}
