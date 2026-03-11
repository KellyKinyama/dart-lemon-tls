import 'dart:typed_data';

enum HelloKind { client, server }

class TLSVersion {
  static const int tls12 = 0x0303;
}

class ClientHello {
  final int legacyVersion;
  final int versionHint;
  final Uint8List random;
  final Uint8List sessionId;
  final List<int> cipherSuites;
  final List<int> legacyCompression;
  final List<TLSExtension> extensions;

  ClientHello({
    required this.legacyVersion,
    required this.versionHint,
    required this.random,
    required this.sessionId,
    required this.cipherSuites,
    required this.legacyCompression,
    required this.extensions,
  });
}

class ServerHello {
  final int legacyVersion;
  final int version;
  final Uint8List random;
  final Uint8List sessionId;
  final int cipherSuite;
  final int legacyCompression;
  final List<TLSExtension> extensions;

  ServerHello({
    required this.legacyVersion,
    required this.version,
    required this.random,
    required this.sessionId,
    required this.cipherSuite,
    required this.legacyCompression,
    required this.extensions,
  });
}

class TLSMessageType {
  static const int clientHello = 1;
  static const int serverHello = 2;
  static const int encryptedExtensions = 8;
  static const int certificate = 11;
  static const int certificateVerify = 15;
  static const int finished = 20;
}

class TLSExt {
  static const supportedVersions = 43;
}

typedef ExtensionEncoder = Uint8List Function(dynamic value);
typedef ExtensionDecoder = dynamic Function(Uint8List data);

class TLSExtensionCodec {
  final ExtensionEncoder? encode;
  final ExtensionDecoder? decode;

  const TLSExtensionCodec({this.encode, this.decode});
}

/// Minimal extension registry so this file compiles; add real codecs as needed.
final Map<String, TLSExtensionCodec> extensionRegistry = <String, TLSExtensionCodec>{
  'supported_versions': const TLSExtensionCodec(),
};

String extNameByCode(int code) {
  switch (code) {
    case TLSExt.supportedVersions:
      return 'supported_versions';
    default:
      return 'ext_$code';
  }
}

int wU8(Uint8List buf, int off, int v) {
  buf[off] = v;
  return off + 1;
}

int wU16(Uint8List buf, int off, int v) {
  buf[off] = (v >> 8) & 0xff;
  buf[off + 1] = v & 0xff;
  return off + 2;
}

int wBytes(Uint8List buf, int off, Uint8List v) {
  buf.setRange(off, off + v.length, v);
  return off + v.length;
}

int rU8(Uint8List buf, int off) {
  return buf[off];
}

int rU16(Uint8List buf, int off) {
  return (buf[off] << 8) | buf[off + 1];
}

Uint8List rBytes(Uint8List buf, int off, int len) {
  return buf.sublist(off, off + len);
}

class TLSExtension {
  final int type;

  /// Registry key for [extensionRegistry].
  final String name;

  /// Raw extension payload (without the 4-byte header: type + length).
  final Uint8List data;

  /// Decoded value for known extensions, if available.
  final dynamic value;

  TLSExtension({
    required this.type,
    required this.name,
    required this.data,
    this.value,
  });
}

List<TLSExtension> parseExtensions(Uint8List buf) {
  int off = 0;

  final n = rU16(buf, off);
  off += 2;

  final end = off + n;

  final out = <TLSExtension>[];

  while (off < end) {
    final t = rU16(buf, off);
    off += 2;

    final l = rU16(buf, off);
    off += 2;

    final d = rBytes(buf, off, l);
    off += l;

    final name = extNameByCode(t);

    final codec = extensionRegistry[name];

    dynamic val;
    if (codec?.decode != null) {
      val = codec!.decode!(d);
    }

    out.add(TLSExtension(type: t, name: name, data: d, value: val));
  }

  return out;
}

Uint8List buildExtensions(List<TLSExtension>? list) {
  if (list == null || list.isEmpty) {
    final e = Uint8List(2);
    wU16(e, 0, 0);
    return e;
  }

  final parts = <Uint8List>[];
  int total = 2;

  for (final ext in list) {
    int type = ext.type;

    Uint8List payload;

    if (ext.data.isNotEmpty) {
      payload = ext.data;
    } else {
      final codec = extensionRegistry[ext.name];
      if (codec?.encode != null) {
        payload = codec!.encode!(ext.value);
      } else {
        payload = Uint8List(0);
      }
    }

    final rec = Uint8List(4 + payload.length);

    int off = 0;
    off = wU16(rec, off, type);
    off = wU16(rec, off, payload.length);
    off = wBytes(rec, off, payload);

    parts.add(rec);
    total += rec.length;
  }

  final out = Uint8List(total);

  int off = 0;
  off = wU16(out, off, total - 2);

  for (final p in parts) {
    off = wBytes(out, off, p);
  }

  return out;
}

// Handshake Message Builder
class TLSHandshakeBuilder {
  static Uint8List buildMessage({
    required String type,
    Map<String, dynamic>? params,
  }) {
    int messageType = 0;
    Uint8List body = Uint8List(0);

    switch (type) {
      case 'server_hello':
        messageType = TLSMessageType.serverHello;
        body = TLSHandshakeBuilder.buildHello(
          HelloKind.server,
          random: params?['random'] as Uint8List,
          sessionId: params?['sessionId'] as Uint8List?,
          cipherSuite: params?['cipherSuite'] as int?,
          legacyCompression: params?['legacyCompression'] as List<int>?,
          extensions: params?['extensions'] as List<TLSExtension>?,
        );
        break;

      case 'client_hello':
        messageType = TLSMessageType.clientHello;
        body = TLSHandshakeBuilder.buildHello(
          HelloKind.client,
          random: params?['random'] as Uint8List,
          sessionId: params?['sessionId'] as Uint8List?,
          cipherSuites: params?['cipherSuites'] as List<int>?,
          legacyCompression: params?['legacyCompression'] as List<int>?,
          extensions: params?['extensions'] as List<TLSExtension>?,
        );
        break;

      case 'encrypted_extensions':
        messageType = TLSMessageType.encryptedExtensions;
        body = buildExtensions(params?['extensions'] as List<TLSExtension>?);
        break;

      case 'certificate':
        messageType = TLSMessageType.certificate;
        body = buildCertificate(params ?? {});
        break;

      case 'certificate_verify':
        messageType = TLSMessageType.certificateVerify;
        body = buildCertificateVerify(params?['scheme'], params?['signature']);
        break;

      case 'finished':
        messageType = TLSMessageType.finished;
        body = params?['data'] ?? Uint8List(0);
        break;

      default:
        throw Exception('Unsupported handshake type: $type');
    }

    final out = Uint8List(4 + body.length);
    final bd = ByteData.sublistView(out);

    bd.setUint8(0, messageType);
    bd.setUint8(1, (body.length >> 16) & 0xff);
    bd.setUint8(2, (body.length >> 8) & 0xff);
    bd.setUint8(3, body.length & 0xff);

    out.setRange(4, 4 + body.length, body);

    return out;
  }

  /// Minimal TLS 1.3 Certificate message builder:
  /// struct { opaque certificate_request_context<0..2^8-1>;
  ///          CertificateEntry certificate_list<0..2^24-1>; } Certificate;
  /// This encodes an empty request context and an empty certificate list by default.
  static Uint8List buildCertificate(Map<String, dynamic> params) {
    final Uint8List context =
        (params['requestContext'] as Uint8List?) ?? Uint8List(0);
    final List<Uint8List> certs =
        (params['certificates'] as List<Uint8List>?) ?? <Uint8List>[];

    // Build certificate_list
    final entries = <Uint8List>[];
    int listLen = 0;

    for (final cert in certs) {
      // CertificateEntry := cert_data(3 bytes len + data) + extensions(2 bytes len)
      final entry = Uint8List(3 + cert.length + 2);
      int o = 0;
      entry[o++] = (cert.length >> 16) & 0xff;
      entry[o++] = (cert.length >> 8) & 0xff;
      entry[o++] = cert.length & 0xff;
      entry.setRange(o, o + cert.length, cert);
      o += cert.length;
      // Empty per-certificate extensions
      entry[o++] = 0x00;
      entry[o++] = 0x00;

      entries.add(entry);
      listLen += entry.length;
    }

    // Total: 1 + context + 3 + list + entries...
    final out = Uint8List(1 + context.length + 3 + listLen);
    int off = 0;

    off = wU8(out, off, context.length);
    off = wBytes(out, off, context);

    out[off++] = (listLen >> 16) & 0xff;
    out[off++] = (listLen >> 8) & 0xff;
    out[off++] = listLen & 0xff;

    for (final e in entries) {
      off = wBytes(out, off, e);
    }

    return out;
  }

  /// Minimal CertificateVerify builder: uint16 scheme + uint16 signature length + signature bytes.
  static Uint8List buildCertificateVerify(dynamic scheme, dynamic signature) {
    final int s = (scheme is int) ? scheme : 0;
    final Uint8List sig = (signature is Uint8List) ? signature : Uint8List(0);

    final out = Uint8List(2 + 2 + sig.length);
    int off = 0;
    off = wU16(out, off, s);
    off = wU16(out, off, sig.length);
    off = wBytes(out, off, sig);
    return out;
  }

  static Uint8List buildHello(
    HelloKind kind, {
    required Uint8List random,
    Uint8List? sessionId,
    List<int>? cipherSuites,
    int? cipherSuite,
    List<int>? legacyCompression,
    List<TLSExtension>? extensions,
  }) {
    final legacyVersion = TLSVersion.tls12;

    Uint8List sid = sessionId ?? Uint8List(0);
    if (sid.length > 32) {
      sid = sid.sublist(0, 32);
    }

    final extBuf = buildExtensions(extensions ?? []);

    if (kind == HelloKind.client) {
      final cs = cipherSuites ?? [0x1301, 0x1302, 0x1303, 0xC02F, 0xC02B];

      final csBlock = Uint8List(2 + cs.length * 2);
      int o = 0;

      o = wU16(csBlock, o, cs.length * 2);

      for (final c in cs) {
        o = wU16(csBlock, o, c);
      }

      final comp = legacyCompression ?? [0];

      final compBlock = Uint8List(1 + comp.length);
      int oc = 0;

      oc = wU8(compBlock, oc, comp.length);

      for (final c in comp) {
        oc = wU8(compBlock, oc, c);
      }

      final out = Uint8List(
        2 +
            32 +
            1 +
            sid.length +
            csBlock.length +
            compBlock.length +
            extBuf.length,
      );

      int off = 0;

      off = wU16(out, off, legacyVersion);
      off = wBytes(out, off, random);

      off = wU8(out, off, sid.length);
      off = wBytes(out, off, sid);

      off = wBytes(out, off, csBlock);
      off = wBytes(out, off, compBlock);
      off = wBytes(out, off, extBuf);

      return out;
    }

    if (kind == HelloKind.server) {
      final cs = cipherSuite ?? 0x1301;

      final out = Uint8List(2 + 32 + 1 + sid.length + 2 + 1 + extBuf.length);

      int off = 0;

      off = wU16(out, off, legacyVersion);
      off = wBytes(out, off, random);

      off = wU8(out, off, sid.length);
      off = wBytes(out, off, sid);

      off = wU16(out, off, cs);

      off = wU8(out, off, 0);

      off = wBytes(out, off, extBuf);

      return out;
    }

    throw Exception('buildHello: invalid kind');
  }

  static dynamic parseHello(int hsType, Uint8List body) {
    final isClient = hsType == TLSMessageType.clientHello;

    int off = 0;

    final legacyVersion = rU16(body, off);
    off += 2;

    final random = rBytes(body, off, 32);
    off += 32;

    final sidLen = rU8(body, off);
    off += 1;

    final sessionId = rBytes(body, off, sidLen);
    off += sidLen;

    if (isClient) {
      final csLen = rU16(body, off);
      off += 2;

      final csEnd = off + csLen;

      final cipherSuites = <int>[];

      while (off < csEnd) {
        final cs = rU16(body, off);
        off += 2;
        cipherSuites.add(cs);
      }

      final compLen = rU8(body, off);
      off += 1;

      final compEnd = off + compLen;
      final legacyCompression = <int>[];

      while (off < compEnd) {
        legacyCompression.add(rU8(body, off));
        off += 1;
      }

      final extRaw = off < body.length ? body.sublist(off) : Uint8List(0);
      final exts = extRaw.isNotEmpty ? parseExtensions(extRaw) : <TLSExtension>[];

      int verHint = legacyVersion;
      for (final e in exts) {
        if (e.type == TLSExt.supportedVersions && e.value is int) {
          verHint = e.value;
        }
      }

      return ClientHello(
        legacyVersion: legacyVersion,
        versionHint: verHint,
        random: random,
        sessionId: sessionId,
        cipherSuites: cipherSuites,
        legacyCompression: legacyCompression,
        extensions: exts,
      );
    } else {
      final cipherSuite = rU16(body, off);
      off += 2;

      final comp = rU8(body, off);
      off += 1;

      final extRaw = off < body.length ? body.sublist(off) : Uint8List(0);
      final exts = extRaw.isNotEmpty ? parseExtensions(extRaw) : <TLSExtension>[];

      int ver = legacyVersion;
      for (final e in exts) {
        if (e.type == TLSExt.supportedVersions && e.value is int) {
          ver = e.value;
        }
      }

      return ServerHello(
        legacyVersion: legacyVersion,
        version: ver,
        random: random,
        sessionId: sessionId,
        cipherSuite: cipherSuite,
        legacyCompression: comp,
        extensions: exts,
      );
    }
  }
}

// Handshake Message Parser
class TLSHandshakeMessage {
  final int type;
  final Uint8List body;

  TLSHandshakeMessage(this.type, this.body);

  static TLSHandshakeMessage parse(Uint8List buf) {
    final bd = ByteData.sublistView(buf);

    final type = bd.getUint8(0);

    final length =
        (bd.getUint8(1) << 16) | (bd.getUint8(2) << 8) | bd.getUint8(3);

    final body = buf.sublist(4, 4 + length);

    return TLSHandshakeMessage(type, body);
  }
}
