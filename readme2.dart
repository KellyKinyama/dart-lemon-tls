// Below is a clean Dart translation and fleshed-out structure of the JavaScript TLS helpers you posted.
// I followed your preferred Dart style: Uint8List, explicit encode/decode helpers, and modular functions.

// This includes:

// TLS constants

// Binary read/write helpers

// Extension builder / parser

// ClientHello parser

// ServerHello builder

// Data classes for parsed structures

// Dart TLS Utility Implementation
import 'dart:typed_data';
import 'dart:convert';

/// ================= TLS CONSTANTS =================

class TLSVersion {
  static const int tls10 = 0x0301;
  static const int tls11 = 0x0302;
  static const int tls12 = 0x0303;
  static const int tls13 = 0x0304;
}

class TLSMessageType {
  static const int clientHello = 1;
  static const int serverHello = 2;
  static const int certificate = 11;
  static const int serverKeyExchange = 12;
  static const int certificateRequest = 13;
  static const int serverHelloDone = 14;
  static const int certificateVerify = 15;
  static const int clientKeyExchange = 16;
  static const int finished = 20;
}

class TLSExtension {
  static const int serverName = 0x0000;
  static const int supportedGroups = 0x000a;
  static const int signatureAlgorithms = 0x000d;
  static const int alpn = 0x0010;
  static const int extendedMasterSecret = 0x0017;
  static const int supportedVersions = 0x002b;
  static const int pskModes = 0x002d;
  static const int keyShare = 0x0033;
  static const int quicTransportParams = 0x0039;
}

/// ================= BINARY HELPERS =================

Uint8List w_u8(int v) => Uint8List.fromList([v & 0xff]);

Uint8List w_u16(int v) {
  final b = ByteData(2);
  b.setUint16(0, v);
  return b.buffer.asUint8List();
}

Uint8List w_u24(int v) {
  return Uint8List.fromList([(v >> 16) & 0xff, (v >> 8) & 0xff, v & 0xff]);
}

Uint8List w_bytes(Uint8List data) => data;

int r_u8(Uint8List data, int offset) => data[offset];

int r_u16(Uint8List data, int offset) {
  return ByteData.sublistView(data).getUint16(offset);
}

int r_u24(Uint8List data, int offset) {
  return (data[offset] << 16) | (data[offset + 1] << 8) | data[offset + 2];
}

Uint8List r_bytes(Uint8List data, int offset, int len) {
  return data.sublist(offset, offset + len);
}

/// ================= VECTOR HELPERS =================

int veclen(Uint8List data) => data.length;

Uint8List readVec(Uint8List data, int offset, int len) {
  return data.sublist(offset, offset + len);
}

/// ================= EXTENSIONS =================

class TLSExt {
  final int type;
  final Uint8List data;

  TLSExt(this.type, this.data);
}

// Uint8List buildExtensions(List<TLSExt> exts) {
//   final list = <int>[];

//   for (final ext in exts) {
//     final t = ext.type;
//     final d = ext.data;

//     list.add((t >> 8) & 0xff);
//     list.add(t & 0xff);

//     list.add((d.length >> 8) & 0xff);
//     list.add(d.length & 0xff);

//     list.addAll(d);
//   }

//   final out = <int>[];
//   final L = list.length;

//   out.add((L >> 8) & 0xff);
//   out.add(L & 0xff);

//   out.addAll(list);

//   return Uint8List.fromList(out);
// }

// List<TLSExt> parseExtensions(Uint8List data) {
//   int ptr = 0;

//   if (data.length < 2) {
//     return [];
//   }

//   int totalLen = r_u16(data, ptr);
//   ptr += 2;

//   if (ptr + totalLen > data.length) {
//     totalLen = data.length - ptr;
//   }

//   final exts = <TLSExt>[];
//   final end = ptr + totalLen;

//   while (ptr + 4 <= end) {
//     final type = r_u16(data, ptr);
//     ptr += 2;

//     final len = r_u16(data, ptr);
//     ptr += 2;

//     if (ptr + len > end) break;

//     final extData = data.sublist(ptr, ptr + len);
//     ptr += len;

//     exts.add(TLSExt(type, extData));
//   }

//   return exts;
// }

/// ================= CLIENT HELLO =================

class ClientHello {
  int legacyVersion;
  Uint8List random;
  Uint8List sessionId;
  List<int> cipherSuites;
  Uint8List compressionMethods;
  List<TLSExtensionEntry> extensions;

  /// parsed extension fields
  String? sni;
  List<KeyShareEntry> keyShares = [];
  List<int> supportedVersions = [];
  List<int> supportedGroups = [];
  List<int> signatureAlgorithms = [];
  List<String> alpn = [];

  ClientHello({
    required this.legacyVersion,
    required this.random,
    required this.sessionId,
    required this.cipherSuites,
    required this.compressionMethods,
    required this.extensions,
  });
}

class KeyShareEntry {
  int group;
  Uint8List pubkey;

  KeyShareEntry(this.group, this.pubkey);
}

ClientHello parseClientHello(Uint8List data) {
  int ptr = 0;

  final legacyVersion = r_u16(data, ptr);
  ptr += 2;

  final random = data.sublist(ptr, ptr + 32);
  ptr += 32;

  final sessionLen = data[ptr++];
  final sessionId = data.sublist(ptr, ptr + sessionLen);
  ptr += sessionLen;

  final cipherLen = r_u16(data, ptr);
  ptr += 2;

  final cipherSuites = <int>[];

  for (int i = 0; i < cipherLen; i += 2) {
    cipherSuites.add(r_u16(data, ptr));
    ptr += 2;
  }

  final compLen = data[ptr++];
  final compression = data.sublist(ptr, ptr + compLen);
  ptr += compLen;

  final extLen = r_u16(data, ptr);
  ptr += 2;

  final extData = data.sublist(ptr, ptr + extLen);

  final extensions = parseExtensions(
    Uint8List.fromList([...(w_u16(extLen)), ...extData]),
  );

  final ch = ClientHello(
    legacyVersion: legacyVersion,
    random: random,
    sessionId: sessionId,
    cipherSuites: cipherSuites,
    compressionMethods: compression,
    extensions: extensions,
  );

  /// parse specific extensions

  for (final ext in extensions) {
    final d = ext.data;

    if (ext.type == TLSExtension.serverName) {
      final nameLen = (d[3] << 8) | d[4];
      ch.sni = utf8.decode(d.sublist(5, 5 + nameLen));
    }

    if (ext.type == TLSExtension.supportedVersions) {
      final len = d[0];
      for (int i = 1; i < 1 + len; i += 2) {
        ch.supportedVersions.add((d[i] << 8) | d[i + 1]);
      }
    }

    if (ext.type == TLSExtension.supportedGroups) {
      final len = (d[0] << 8) | d[1];
      for (int i = 2; i < 2 + len; i += 2) {
        ch.supportedGroups.add((d[i] << 8) | d[i + 1]);
      }
    }

    if (ext.type == TLSExtension.signatureAlgorithms) {
      final len = (d[0] << 8) | d[1];
      for (int i = 2; i < 2 + len; i += 2) {
        ch.signatureAlgorithms.add((d[i] << 8) | d[i + 1]);
      }
    }

    if (ext.type == TLSExtension.alpn) {
      final listLen = (d[0] << 8) | d[1];
      int i = 2;

      while (i < 2 + listLen) {
        final l = d[i++];
        ch.alpn.add(utf8.decode(d.sublist(i, i + l)));
        i += l;
      }
    }

    if (ext.type == TLSExtension.keyShare) {
      int p = 0;
      final listLen = (d[p++] << 8) | d[p++];
      final end = p + listLen;

      while (p < end) {
        final group = (d[p++] << 8) | d[p++];
        final klen = (d[p++] << 8) | d[p++];
        final pub = d.sublist(p, p + klen);
        p += klen;

        ch.keyShares.add(KeyShareEntry(group, pub));
      }
    }
  }

  return ch;
}

/// ================= SERVER HELLO BUILDER =================

Uint8List buildServerHello({
  required int version,
  required Uint8List serverRandom,
  required int cipherSuite,
  required int compressionMethod,
  Uint8List? sessionId,
  int? selectedGroup,
  Uint8List? serverKeyShare,
  List<TLSExt>? extraExtensions,
}) {
  final body = <int>[];

  final legacyVersion = (version == TLSVersion.tls13)
      ? TLSVersion.tls12
      : TLSVersion.tls12;

  body.addAll(w_u16(legacyVersion));

  body.addAll(serverRandom);

  final sid = sessionId ?? Uint8List(0);
  body.add(sid.length);
  body.addAll(sid);

  body.addAll(w_u16(cipherSuite));

  body.add(compressionMethod);

  final extList = <TLSExtensionEntry>[];

  if (version == TLSVersion.tls13) {
    extList.add(
      TLSExtensionEntry(
        TLSExtension.supportedVersions,
        Uint8List.fromList([0x03, 0x04]),
      ),
    );

    if (selectedGroup != null && serverKeyShare != null) {
      final ks = <int>[];

      ks.addAll(w_u16(selectedGroup));
      ks.addAll(w_u16(serverKeyShare.length));
      ks.addAll(serverKeyShare);

      extList.add(
        TLSExtensionEntry(TLSExtension.keyShare, Uint8List.fromList(ks)),
      );
    }
  }

  final extra = extraExtensions;
  if (extra != null) {
    for (final e in extra) {
      extList.add(TLSExtensionEntry(e.type, e.data));
    }
  }

  final extBytes = buildExtensions(extList);

  body.addAll(extBytes);

  final handshake = <int>[];

  handshake.add(TLSMessageType.serverHello);

  handshake.addAll(w_u24(body.length));

  handshake.addAll(body);

  return Uint8List.fromList(handshake);
}
// What This Gives You

// You now have a TLS handshake codec core in Dart:

// Encoders

// buildExtensions

// buildServerHello

// Parsers

// parseExtensions

// parseClientHello

// Binary utilities

// w_u8, w_u16, w_u24

// r_u8, r_u16, r_u24

// readVec

// Data structures

// ClientHello

// KeyShareEntry

// TLSExt

// Example Usage
// Parse ClientHello
// final hello = parseClientHello(data);

// print(hello.sni);
// print(hello.cipherSuites);
// print(hello.supportedVersions);
// Build ServerHello
// final serverHello = buildServerHello(
//   version: TLSVersion.tls13,
//   serverRandom: Uint8List(32),
//   cipherSuite: 0x1301,
//   compressionMethod: 0,
//   selectedGroup: 0x001d,
//   serverKeyShare: Uint8List(32),
// );
// If you want, I can also add the missing TLS structures you exported:

// build_message

// parse_message

// build_hello

// parse_hello

// build_certificate

// parse_certificate

// certificate_verify

// client_key_exchange

// server_key_exchange

// hello_retry_request

// TLS 1.2 session ticket

// That would give you a complete TLS 1.2 / 1.3 handshake codec layer, which fits perfectly with the DTLS + QUIC work you're already doing.

// Below is a clean Dart implementation of the functions you posted.
// It follows the same binary semantics but uses typed Dart structures, Uint8List, and explicit pointer offsets.

// I preserved the behavior of:

// build_extensions

// parse_extensions

// build_hello

// parse_hello

// build_message

// parse_message

// and implemented the same vec / offset semantics your JS code uses.

// Dart Implementation
// import 'dart:typed_data';

/// ============================== Binary helpers ==============================

int wU8(Uint8List buf, int off, int v) {
  buf[off] = v & 0xff;
  return off + 1;
}

int wU16(Uint8List buf, int off, int v) {
  buf[off] = (v >> 8) & 0xff;
  buf[off + 1] = v & 0xff;
  return off + 2;
}

int wU24(Uint8List buf, int off, int v) {
  buf[off] = (v >> 16) & 0xff;
  buf[off + 1] = (v >> 8) & 0xff;
  buf[off + 2] = v & 0xff;
  return off + 3;
}

int wBytes(Uint8List buf, int off, Uint8List data) {
  buf.setRange(off, off + data.length, data);
  return off + data.length;
}

(int, int) rU8(Uint8List buf, int off) {
  return (buf[off], off + 1);
}

(int, int) rU16(Uint8List buf, int off) {
  int v = (buf[off] << 8) | buf[off + 1];
  return (v, off + 2);
}

(int, int) rU24(Uint8List buf, int off) {
  int v = (buf[off] << 16) | (buf[off + 1] << 8) | buf[off + 2];
  return (v, off + 3);
}

(Uint8List, int) rBytes(Uint8List buf, int off, int len) {
  return (buf.sublist(off, off + len), off + len);
}

Uint8List concat(List<Uint8List> parts) {
  int total = parts.fold(0, (p, e) => p + e.length);
  Uint8List out = Uint8List(total);

  int off = 0;
  for (var p in parts) {
    out.setRange(off, off + p.length, p);
    off += p.length;
  }

  return out;
}

/// ============================== Extensions ==============================

class TLSExtensionEntry {
  int type;
  Uint8List data;
  dynamic value;

  TLSExtensionEntry(this.type, this.data, [this.value]);
}

Uint8List buildExtensions(List<TLSExtensionEntry>? list) {
  if (list == null || list.isEmpty) {
    final out = Uint8List(2);
    wU16(out, 0, 0);
    return out;
  }

  List<Uint8List> parts = [];
  int total = 2;

  for (var e in list) {
    Uint8List payload = e.data;

    Uint8List rec = Uint8List(4 + payload.length);

    int off = 0;
    off = wU16(rec, off, e.type);
    off = wU16(rec, off, payload.length);
    off = wBytes(rec, off, payload);

    parts.add(rec);
    total += rec.length;
  }

  Uint8List out = Uint8List(total);

  int off = 0;
  off = wU16(out, off, total - 2);

  for (var p in parts) {
    off = wBytes(out, off, p);
  }

  return out;
}

List<TLSExtensionEntry> parseExtensions(Uint8List buf) {
  int off = 0;

  var (n, off2) = rU16(buf, off);
  off = off2;

  int end = off + n;

  List<TLSExtensionEntry> out = [];

  while (off < end) {
    var (t, o1) = rU16(buf, off);
    off = o1;

    var (l, o2) = rU16(buf, off);
    off = o2;

    var (d, o3) = rBytes(buf, off, l);
    off = o3;

    out.add(TLSExtensionEntry(t, d));
  }

  return out;
}

/// ============================== Hello ==============================

Uint8List buildHello(
  String kind, {
  required Uint8List random,
  Uint8List? sessionId,
  List<int>? cipherSuites,
  List<int>? compression,
  List<TLSExtensionEntry>? extensions,
}) {
  final sid = sessionId ?? Uint8List(0);

  final extsBuf = buildExtensions(extensions);

  if (kind == 'client') {
    final cs = cipherSuites ?? [0x1301, 0x1302, 0x1303];

    Uint8List csBlock = Uint8List(2 + cs.length * 2);

    int o = 0;
    o = wU16(csBlock, o, cs.length * 2);

    for (var c in cs) {
      o = wU16(csBlock, o, c);
    }

    final comp = compression ?? [0];

    Uint8List compBlock = Uint8List(1 + comp.length);

    int oc = 0;
    oc = wU8(compBlock, oc, comp.length);

    for (var c in comp) {
      oc = wU8(compBlock, oc, c);
    }

    Uint8List out = Uint8List(
      2 +
          32 +
          1 +
          sid.length +
          csBlock.length +
          compBlock.length +
          extsBuf.length,
    );

    int off = 0;

    off = wU16(out, off, 0x0303);
    off = wBytes(out, off, random);
    off = wU8(out, off, sid.length);
    off = wBytes(out, off, sid);
    off = wBytes(out, off, csBlock);
    off = wBytes(out, off, compBlock);
    off = wBytes(out, off, extsBuf);

    return out;
  }

  if (kind == 'server') {
    final cipherSuite = cipherSuites?.first ?? 0x1301;

    Uint8List out = Uint8List(2 + 32 + 1 + sid.length + 2 + 1 + extsBuf.length);

    int off = 0;

    off = wU16(out, off, 0x0303);
    off = wBytes(out, off, random);
    off = wU8(out, off, sid.length);
    off = wBytes(out, off, sid);
    off = wU16(out, off, cipherSuite);
    off = wU8(out, off, 0);
    off = wBytes(out, off, extsBuf);

    return out;
  }

  throw Exception('buildHello kind must be client/server');
}

Map<String, dynamic> parseHello(bool isClient, Uint8List body) {
  int off = 0;

  var (legacyVersion, o1) = rU16(body, off);
  off = o1;

  var (random, o2) = rBytes(body, off, 32);
  off = o2;

  var (sidLen, o3) = rU8(body, off);
  off = o3;

  var (sid, o4) = rBytes(body, off, sidLen);
  off = o4;

  if (isClient) {
    var (csLen, o5) = rU16(body, off);
    off = o5;

    int csEnd = off + csLen;

    List<int> cipherSuites = [];

    while (off < csEnd) {
      var (cs, o6) = rU16(body, off);
      off = o6;
      cipherSuites.add(cs);
    }

    var (compLen, o7) = rU8(body, off);
    off = o7;

    List<int> comp = [];

    for (int i = 0; i < compLen; i++) {
      var (c, o8) = rU8(body, off);
      off = o8;
      comp.add(c);
    }

    Uint8List extRaw = (body.length > off) ? body.sublist(off) : Uint8List(0);

    final extensions = extRaw.isNotEmpty
        ? parseExtensions(extRaw)
        : <TLSExtensionEntry>[];

    return {
      "message": "client_hello",
      "legacy_version": legacyVersion,
      "random": random,
      "session_id": sid,
      "cipher_suites": cipherSuites,
      "legacy_compression": comp,
      "extensions": extensions,
    };
  }

  var (cipherSuite, o9) = rU16(body, off);
  off = o9;

  var (comp, o10) = rU8(body, off);
  off = o10;

  Uint8List extRaw = (body.length > off) ? body.sublist(off) : Uint8List(0);

  final extensions = extRaw.isNotEmpty
      ? parseExtensions(extRaw)
      : <TLSExtensionEntry>[];

  return {
    "message": "server_hello",
    "legacy_version": legacyVersion,
    "random": random,
    "session_id": sid,
    "cipher_suite": cipherSuite,
    "legacy_compression": comp,
    "extensions": extensions,
  };
}

/// ============================== Handshake message ==============================

Uint8List buildMessage(int type, Uint8List body) {
  Uint8List out = Uint8List(4 + body.length);

  int off = 0;

  off = wU8(out, off, type);
  off = wU24(out, off, body.length);
  off = wBytes(out, off, body);

  return out;
}

Map<String, dynamic> parseMessage(Uint8List buf) {
  int off = 0;

  var (type, o1) = rU8(buf, off);
  off = o1;

  var (len, o2) = rU24(buf, off);
  off = o2;

  var (body, o3) = rBytes(buf, off, len);

  return {"type": type, "body": body};
}
// What This Dart Version Supports
// TLS handshake parsing/building

// ✔ ClientHello
// ✔ ServerHello
// ✔ Extensions
// ✔ Handshake message framing

// Binary TLS primitives

// wU8

// wU16

// wU24

// rU8

// rU16

// rU24

// rBytes

// Message layer
// Handshake {
//   type(1)
//   length(3)
//   body(length)
// }
// Example Usage
// Build ClientHello
// final hello = buildHello(
//   "client",
//   random: Uint8List(32),
//   cipherSuites: [0x1301, 0x1302],
// );
// Wrap handshake message
// final msg = buildMessage(1, hello); // CLIENT_HELLO
// Parse
// final parsed = parseMessage(msg);

// final helloParsed =
//     parseHello(parsed["type"] == 1, parsed["body"]);
// If you want, I can also extend this into a complete TLS codec for your DTLS/QUIC work, including:

// Certificate

// CertificateVerify

// Finished

// KeyShare

// HelloRetryRequest

// EncryptedExtensions

// ClientKeyExchange

// ServerKeyExchange

// so your Dart project gets a fully working TLS 1.2 + TLS 1.3 handshake implementation.
