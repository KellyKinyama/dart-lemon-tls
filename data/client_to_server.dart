// >>> Flow 1 (client to server)
import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:dart_lemon_tls/crypto.dart';

import 'function.dart';

class TlsExtension {
  int type;
  Uint8List data;
  TlsExtension({required this.type, required this.data});
}

class ClientHello {
  late List<dynamic> alpn;
  late List<int> cipher_suites;
  late Uint8List compression_methods;
  late Uint8List? cookie;
  late List<TlsExtension> extensions;
  late List<dynamic> key_shares;
  late int legacy_version;
  late int max_fragment_length;
  late Uint8List padding;
  late Uint8List pre_shared_key;
  late List<dynamic> psk_key_exchange_modes;
  late Uint8List random;
  late Uint8List renegotiation_info;
  late Uint8List session_id;
  late List<dynamic> signature_algorithms;
  late String sni;
  late List<dynamic> supported_groups;
  late List<dynamic> supported_versions;
  late Uint8List unknown_extensions;

  ClientHello({
    required this.alpn,
    required this.cipher_suites,
    required this.compression_methods,
    required this.cookie,
    required this.extensions,
    required this.key_shares,
    required this.legacy_version,
    required this.max_fragment_length,
    required this.padding,
    required this.pre_shared_key,
    required this.psk_key_exchange_modes,
    required this.random,
    required this.renegotiation_info,
    required this.session_id,
    required this.signature_algorithms,
    required this.sni,
    required this.supported_groups,
    required this.supported_versions,
    required this.unknown_extensions,
  });
}

ClientHello parse_client_hello(Uint8List data) {
  int ptr = 0;

  int legacy_version = (data[ptr++] << 8) | data[ptr++];
  Uint8List random = data.sublist(ptr, ptr + 32);
  ptr += 32;
  int session_id_len = data[ptr++];
  Uint8List session_id = data.sublist(ptr, ptr + session_id_len);
  ptr += session_id_len;

  int cipher_suites_len = (data[ptr++] << 8) | data[ptr++];
  List<int> cipher_suites = [];
  for (var i = 0; i < cipher_suites_len; i += 2) {
    var code = (data[ptr++] << 8) | data[ptr++];
    cipher_suites.add(code);
  }

  int compression_methods_len = data[ptr++];
  Uint8List compression_methods = data.sublist(
    ptr,
    ptr + compression_methods_len,
  );
  ptr += compression_methods_len;

  int extensions_len = (data[ptr++] << 8) | data[ptr++];
  List<TlsExtension> extensions = [];
  var ext_end = ptr + extensions_len;
  while (ptr < ext_end) {
    var ext_type = (data[ptr++] << 8) | data[ptr++];
    var ext_len = (data[ptr++] << 8) | data[ptr++];
    var ext_data = data.sublist(ptr, ptr + ext_len);
    ptr += ext_len;
    extensions.add(TlsExtension(type: ext_type, data: ext_data));
  }

  var sni = null;
  var key_shares = [];
  var supported_versions = [];
  var supported_groups = [];
  var signature_algorithms = [];
  var alpn = [];
  var max_fragment_length = null;
  var padding = null;
  Uint8List? cookie = null;
  var psk_key_exchange_modes = [];
  var pre_shared_key = null;
  var renegotiation_info = null;
  var unknown_extensions = null;

  for (var ext in extensions) {
    Uint8List ext_data = Uint8List.fromList(ext.data);
    if (ext.type == 0x00) {
      // SNI
      var list_len = (ext_data[0] << 8) | ext_data[1];
      var name_type = ext_data[2];
      var name_len = (ext_data[3] << 8) | ext_data[4];
      var name = utf8.decode(ext_data.sublist(5, 5 + name_len));
      sni = name;
    }
    if (ext.type == 0x33) {
      var ptr2 = 0;
      var list_len = (ext_data[ptr2++] << 8) | ext_data[ptr2++];
      var end = ptr2 + list_len;
      while (ptr2 < end) {
        var group = (ext_data[ptr2++] << 8) | ext_data[ptr2++];
        var key_len = (ext_data[ptr2++] << 8) | ext_data[ptr2++];
        var pubkey = ext_data.sublist(ptr2, ptr2 + key_len);
        ptr2 += key_len;
        key_shares.add({group, pubkey});
      }
    }
    if (ext.type == 0x2b) {
      // supported_versions
      var len = ext_data[0];
      for (var i = 1; i < 1 + len; i += 2) {
        var ver = (ext_data[i] << 8) | ext_data[i + 1];
        supported_versions.add(ver);
      }
    }
    if (ext.type == 0x0a) {
      // supported_groups
      var len = (ext_data[0] << 8) | ext_data[1];
      for (var i = 2; i < 2 + len; i += 2) {
        supported_groups.add((ext_data[i] << 8) | ext_data[i + 1]);
      }
    }
    if (ext.type == 0x0d) {
      // signature_algorithms
      var len = (ext_data[0] << 8) | ext_data[1];
      for (var i = 2; i < 2 + len; i += 2) {
        signature_algorithms.add((ext_data[i] << 8) | ext_data[i + 1]);
      }
    }
    if (ext.type == 0x10) {
      // ALPN
      var list_len = (ext_data[0] << 8) | ext_data[1];
      var i = 2;
      while (i < 2 + list_len) {
        var name_len = ext_data[i++];
        var proto = utf8.decode(ext_data.sublist(i, i + name_len));
        alpn.add(proto);
        i += name_len;
      }
    }
    if (ext.type == 0x39) {
      // quic_transport_parameters
      unknown_extensions = ext.data;
    }
    if (ext.type == 0x01) {
      // Max Fragment Length
      max_fragment_length = ext_data[0];
    }
    if (ext.type == 0x15) {
      // Padding
      padding = ext_data;
    }
    if (ext.type == 0x002a) {
      // Cookie
      var len = (ext_data[0] << 8) | ext_data[1];
      cookie = ext_data.sublist(2, 2 + len);
    }
    if (ext.type == 0x2d) {
      // PSK Key Exchange Modes
      var len = ext_data[0];
      for (var i = 1; i <= len; i++) {
        psk_key_exchange_modes.add(ext_data[i]);
      }
    }
    if (ext.type == 0x29) {
      // PreSharedKey (placeholder)
      pre_shared_key = ext_data;
    }
    if (ext.type == 0xff01) {
      // Renegotiation Info
      renegotiation_info = ext_data;
    }
  }

  return ClientHello(
    legacy_version: legacy_version,
    random: random,
    session_id: session_id,
    cipher_suites: cipher_suites,
    compression_methods: compression_methods,
    extensions: extensions,
    sni: sni,
    key_shares: key_shares,
    supported_versions: supported_versions,
    supported_groups: supported_groups,
    signature_algorithms: signature_algorithms,
    alpn: alpn,
    max_fragment_length: max_fragment_length,
    padding: padding,
    cookie: cookie,
    psk_key_exchange_modes: psk_key_exchange_modes,
    pre_shared_key: pre_shared_key,
    renegotiation_info: renegotiation_info,
    unknown_extensions: unknown_extensions,
  );
}

Uint8List build_server_hello(params) {
  var version = params.version ?? 0;
  var body = [];

  // 1) legacy_version
  int legacy_version = (version == 0x0304) ? 0x0303 : 0x0303;
  body.add([(legacy_version >> 8) & 0xFF, legacy_version & 0xFF]);

  // 2) random
  var rnd = params.server_random;
  for (var i = 0; i < rnd.length; i++) {
    body.add(rnd[i]);
  }

  // 3) legacy_session_id
  var sid = params.legacy_session_id ?? Uint8List(0);
  body.add(sid.length & 0xFF);
  for (var i = 0; i < sid.length; i++) {
    body.add(sid[i]);
  }

  // 4) cipher_suite
  var cs = params.cipher_suite | 0;
  body.addAll([(cs >>> 8) & 0xFF, cs & 0xFF]);

  // 5) legacy_compression_method
  body.add(params.compression_method ?? 0);

  // 6) extensions
  var exts = [];

  if (version == 0x0304) {
    // --- TLS 1.3 extensions ---

    // supported_versions (0x002b)
    exts.addAll([0x00, 0x2b]); // type
    exts.add([0x00, 0x02]); // len=2
    exts.add([0x03, 0x04]); // TLS1.3

    // key_share (0x0033)
    var group = params.selected_group ?? 0;
    var pub = params.server_key_share;
    var ks = [];
    ks.addAll([(group >>> 8) & 0xFF, group & 0xFF]);
    ks.addAll([(pub.length >>> 8) & 0xFF, pub.length & 0xFF]);
    for (var j = 0; j < pub.length; j++) {
      ks.add(pub[j]);
    }

    exts.addAll([0x00, 0x33]); // type
    exts.addAll([(ks.length >>> 8) & 0xFF, ks.length & 0xFF]);
    for (var j = 0; j < ks.length; j++) {
      exts.add(ks[j]);
    }
  } else if (version == 0x0303) {
    // --- TLS 1.2 extensions (אופציונלי) ---

    if (params.secure_renegotiation) {
      // renegotiation_info (0xFF01), length=1, value=0x00
      exts.addAll([0xFF, 0x01]);
      exts.addAll([0x00, 0x01]);
      exts.add(0x00);
    }
    if (params.extended_master_secret) {
      // extended_master_secret (0x0017), empty
      exts.addAll([0x00, 0x17]);
      exts.addAll([0x00, 0x00]);
    }
  }

  if (params.extra_extensions && params.extra_extensions.length) {
    for (var e = 0; e < params.extra_extensions.length; e++) {
      var ext = params.extra_extensions[e];
      var et = ext.type | 0;
      var ed = ext.data;
      exts.addAll([(et >>> 8) & 0xFF, et & 0xFF]);
      exts.addAll([(ed.length >>> 8) & 0xFF, ed.length & 0xFF]);
      for (var k = 0; k < ed.length; k++) {
        exts.add(ed[k]);
      }
    }
  }

  body.addAll([(exts.length >>> 8) & 0xFF, exts.length & 0xFF]);
  for (var i = 0; i < exts.length; i++) {
    body.add(exts[i]);
  }

  // 7) Handshake header (ServerHello=2)
  List<int> sh = [];
  sh.add(2); // msg_type=server_hello
  var len = body.length;
  sh.addAll([(len >>> 16) & 0xFF, (len >> 8) & 0xFF, len & 0xFF]);
  for (var i = 0; i < body.length; i++) {
    sh.add(body[i]);
  }

  return Uint8List.fromList(sh);
}

Uint8List build_extensions(List<TlsExtension> exts) {
  // מרכיבים את רשימת ההרחבות (ללא שדה האורך הראשי)
  var list = [];
  for (var i = 0; i < exts.length; i++) {
    var t = exts[i].type | 0;
    var d = exts[i].data;

    // type (2B)
    list.addAll([(t >>> 8) & 0xFF, t & 0xFF]);
    // len  (2B)
    list.addAll([(d.length >>> 8) & 0xFF, d.length & 0xFF]);
    // data
    for (var k = 0; k < d.length; k++) {
      list.add(d[k]);
    }
  }

  // עוטפים באורך כולל דו־בתי
  List<int> out = [];
  var L = list.length;
  out.addAll([(L >>> 8) & 0xFF, L & 0xFF]);
  for (var j = 0; j < list.length; j++) {
    out.add(list[j]);
  }

  return Uint8List.fromList(out);
}

List<TlsExtension> parse_extensions(Uint8List data) {
  var ptr = 0;
  if (data.length < 2) return [];

  var totalLen = (data[ptr++] << 8) | data[ptr++];
  if (ptr + totalLen > data.length) totalLen = data.length - ptr; // גידור

  List<TlsExtension> exts = [];
  var end = ptr + totalLen;

  while (ptr + 4 <= end) {
    var type = (data[ptr++] << 8) | data[ptr++];
    var len = (data[ptr++] << 8) | data[ptr++];
    if (ptr + len > end) break; // שבור – עוצרים

    var extData = data.sublist(ptr, ptr + len);
    ptr += len;

    exts.add(TlsExtension(type: type, data: extData));
  }

  return exts;
}

Uint8List build_certificate(params) {
  // Unified API:
  //   { version: TLS_VERSION.TLS1_2 | TLS_VERSION.TLS1_3,
  //     entries?: [ { cert: Uint8Array|string, extensions?: Uint8Array|ext-list } ],
  //     request_context?: Uint8Array|string,
  //     // backward-compat:
  //     certs?: [Uint8Array|string] }
  //
  // TLS 1.3 → מחזיר:  request_context (vec<1>) || certificate_list (vec<3> של [ cert(vec<3>) || extensions(vec<2>) ]*)
  // TLS 1.2 → מחזיר:  certificate_list (vec<3> של cert(vec<3>)*), מתעלם מ-extensions/request_context

  var v = (params.version ?? TLS_VERSION.TLS1_2) as TLS_VERSION;

  // Normalize to entries[] always
  List entries = params.entries ? params.entries.slice() : [];
  if ((params.certs as List).isNotEmpty) {
    // backward-compat: { certs:[...] } → entries:[{cert},...]
    entries = params.certs.map((c) {
      return (cert: c);
    });
  }
  // if (!entries) entries = [];

  if (v == TLS_VERSION.TLS1_3) {
    var ctx = toU8(params.request_context ?? Uint8List(0));

    List<Uint8List> entryParts = [];
    for (var i = 0; i < entries.length; i++) {
      var certBytes = toU8(entries[i].cert ?? Uint8List(0));
      var certVec = veclen(3, certBytes); // cert_data vec<3>

      var extRaw = entries[i].extensions;
      if (extRaw is List<TlsExtension>) {
        // list of ext objects → encode to vec<2>
        extRaw = build_extensions(extRaw);
      } else if (extRaw is Uint8List) {
        // already raw bytes; ensure it's vec<2>
        extRaw = isVec2(extRaw) ? extRaw : veclen(2, extRaw);
      } else {
        // no extensions
        extRaw = veclen(2, Uint8List(0));
      }

      entryParts.add(Uint8List.fromList([certVec, ...(extRaw as Uint8List)]));
    }

    var ctxVec = veclen(1, ctx);
    var listVec = veclen(3, concatUint8Arrays(entryParts));
    return concatUint8Arrays([
      Uint8List.fromList([ctxVec, listVec]),
    ]);
  } else {
    // TLS 1.2: only certificate_list (vec<3> of cert(vec<3>)*), ignore per-entry extensions & request_context
    var certListParts = [];
    for (var j = 0; j < entries.length; j++) {
      var c = toU8(entries[j].cert ?? Uint8List(0));
      certListParts.add(veclen(3, c));
    }
    // return veclen(3, concatUint8Arrays(certListParts));
    throw UnimplementedError();
  }
}

class CertificateEntry {
  Uint8List cert;
  List<TlsExtension> extensions;

  CertificateEntry({required this.cert, required this.extensions});
}

class Certificate {
  List<CertificateEntry> entries;

  Certificate(this.entries);
}

dynamic parse_certificate(Uint8List body) {
  // תמיד מחזיר:
  // {
  //   version: TLS_VERSION.TLS1_2 | TLS_VERSION.TLS1_3,
  //   request_context?: Uint8Array,         // רק ב-1.3
  //   entries: [ { cert: Uint8Array, extensions?: any[] } ]  // ב-1.2 אין extensions
  // }

  // נסה לזהות TLS 1.3: rc(vec<1>) ואז list(vec<3> של [cert(vec<3>) || exts(vec<2>)]*)
  if (body.length >= 4) {
    int off = 0;
    int rcLen;
    [rcLen, off] = r_u8(body, off); // 1 byte
    final afterCtx = off + rcLen; // off מצביע אחרי rcLen (כלומר 1)
    if (afterCtx + 3 <= body.length) {
      int listLen, off2 = afterCtx; // התחלת certificate_list
      (listLen, off2) = r_u24(body, off2); // 3 bytes
      if (afterCtx + 3 + listLen == body.length) {
        // נראה כמו 1.3 תקני
        final request_context = body.sublist(off, off + rcLen);
        off = off2;
        final end = off2 + listLen;

        final List<CertificateEntry> entries = [];
        while (off < end) {
          int certLen;
          (certLen, off) = r_u24(body, off); // cert_data vec<3>
          Uint8List cert;
          (cert, off) = r_bytes(body, off, certLen);

          int? extLen;
          (extLen, off) = r_u16(body, off); // extensions vec<2>
          Uint8List extRaw;
          (extRaw, off) = r_bytes(body, off, extLen);

          final List<TlsExtension> extensions = parse_extensions(extRaw);
          entries.add(CertificateEntry(cert: cert, extensions: extensions));
        }

        return (
          version: TLS_VERSION.TLS1_3,
          request_context: request_context,
          entries: entries,
        );
      }
    }
  }

  // אחרת: TLS 1.2 — certificate_list(vec<3>) של cert(vec<3>)* ללא הרחבות
  int off3 = 0;
  int listLen2;
  (listLen2, off3) = r_u24(body, off3);

  final end2 = off3 + listLen2;
  if (end2 != body.length) {
    // התאוששות קלה: אם האורך לא תואם, ננסה לפחות לא לקרוס (אפשר גם לזרוק שגיאה)
    throw Exception('Bad TLS1.2 Certificate length');
  }

  final List<Uint8List> entries12 = [];
  while (off3 < math.min(end2, body.length)) {
    int len3;
    (len3, off3) = r_u24(body, off3);
    Uint8List cert;
    (cert, off3) = r_bytes(body, off3, len3);
    entries12.add(cert); // אין extensions ב-1.2
  }

  return (version: TLS_VERSION.TLS1_2, entries: entries12);
}

final clientHello = [
  ...[
    0x16,
    0x03,
    0x01,
    0x00,
    0xfe,
    0x01,
    0x00,
    0x00,
    0xfa,
    0x03,
    0x03,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
  ], // |................|
  ...[
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
  ], // |................|
  ...[
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x20,
    0x00,
    0x00,
    0x00,
    0x00,
  ], // |........... ....|
  ...[
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
  ], // |................|
  ...[
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x32,
    0xcc,
    0xa9,
  ], // |.............2..|
  ...[
    0xcc,
    0xa8,
    0xc0,
    0x2b,
    0xc0,
    0x2f,
    0xc0,
    0x2c,
    0xc0,
    0x30,
    0xc0,
    0x09,
    0xc0,
    0x13,
    0xc0,
    0x0a,
  ], // |...+./.,.0......|
  ...[
    0xc0,
    0x14,
    0x00,
    0x9c,
    0x00,
    0x9d,
    0x00,
    0x2f,
    0x00,
    0x35,
    0xc0,
    0x12,
    0x00,
    0x0a,
    0xc0,
    0x23,
  ], // |......./.5.....#|
  ...[
    0xc0,
    0x27,
    0x00,
    0x3c,
    0xc0,
    0x07,
    0xc0,
    0x11,
    0x00,
    0x05,
    0x13,
    0x03,
    0x13,
    0x01,
    0x13,
    0x02,
  ], // |.'.<............|
  ...[
    0x01,
    0x00,
    0x00,
    0x7f,
    0x00,
    0x0b,
    0x00,
    0x02,
    0x01,
    0x00,
    0xff,
    0x01,
    0x00,
    0x01,
    0x00,
    0x00,
  ], // |................|
  ...[
    0x17,
    0x00,
    0x00,
    0x00,
    0x12,
    0x00,
    0x00,
    0x00,
    0x05,
    0x00,
    0x05,
    0x01,
    0x00,
    0x00,
    0x00,
    0x00,
  ], // |................|
  ...[
    0x00,
    0x0a,
    0x00,
    0x0a,
    0x00,
    0x08,
    0x00,
    0x1d,
    0x00,
    0x17,
    0x00,
    0x18,
    0x00,
    0x19,
    0x00,
    0x0d,
  ], // |................|
  ...[
    0x00,
    0x1a,
    0x00,
    0x18,
    0x08,
    0x04,
    0x04,
    0x03,
    0x08,
    0x07,
    0x08,
    0x05,
    0x08,
    0x06,
    0x04,
    0x01,
  ], // |................|
  ...[
    0x05,
    0x01,
    0x06,
    0x01,
    0x05,
    0x03,
    0x06,
    0x03,
    0x02,
    0x01,
    0x02,
    0x03,
    0x00,
    0x2b,
    0x00,
    0x09,
  ], // |.............+..|
  ...[
    0x08,
    0x03,
    0x04,
    0x03,
    0x03,
    0x03,
    0x02,
    0x03,
    0x01,
    0x00,
    0x33,
    0x00,
    0x26,
    0x00,
    0x24,
    0x00,
  ], // |..........3.&.$.|
  ...[
    0x1d,
    0x00,
    0x20,
    0x2f,
    0xe5,
    0x7d,
    0xa3,
    0x47,
    0xcd,
    0x62,
    0x43,
    0x15,
    0x28,
    0xda,
    0xac,
    0x5f,
  ], // |.. /.}.G.bC.(.._|
  ...[
    0xbb,
    0x29,
    0x07,
    0x30,
    0xff,
    0xf6,
    0x84,
    0xaf,
    0xc4,
    0xcf,
    0xc2,
    0xed,
    0x90,
    0x99,
    0x5f,
    0x58,
  ], // |.).0.........._X|
  ...[0xcb, 0x3b, 0x74],
]; // |.;t|
// >>> Flow 2 (server to client)
final serverHello = [
  ...[
    0x16,
    0x03,
    0x03,
    0x00,
    0x7a,
    0x02,
    0x00,
    0x00,
    0x76,
    0x03,
    0x03,
    0x63,
    0xfa,
    0xe1,
    0x78,
    0xd5,
  ], // |....z...v..c..x.|
  ...[
    0x53,
    0x77,
    0x64,
    0x44,
    0x97,
    0x45,
    0x79,
    0x94,
    0xe7,
    0x79,
    0xdd,
    0xda,
    0x70,
    0x81,
    0x46,
    0x66,
  ], // |SwdD.Ey..y..p.Ff|
  ...[
    0xac,
    0x7c,
    0x77,
    0xa2,
    0xf9,
    0x29,
    0xca,
    0x48,
    0xe6,
    0x53,
    0x56,
    0x20,
    0x00,
    0x00,
    0x00,
    0x00,
  ], // |.|w..).H.SV ....|
  ...[
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
  ], // |................|
  ...[
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00,
    0x13,
    0x01,
    0x00,
    0x00,
  ], // |................|
  ...[
    0x2e,
    0x00,
    0x2b,
    0x00,
    0x02,
    0x03,
    0x04,
    0x00,
    0x33,
    0x00,
    0x24,
    0x00,
    0x1d,
    0x00,
    0x20,
    0x36,
  ], // |..+.....3.$... 6|
  ...[
    0xe2,
    0xc3,
    0xa0,
    0x14,
    0xf4,
    0x9c,
    0x50,
    0x9c,
    0x08,
    0x03,
    0x5e,
    0xc2,
    0xb8,
    0x4b,
    0x66,
    0x85,
  ], // |......P...^..Kf.|
  ...[
    0x71,
    0xfb,
    0xbb,
    0x20,
    0x6e,
    0x97,
    0x3a,
    0xf6,
    0x74,
    0xbe,
    0x02,
    0x31,
    0x29,
    0x8e,
    0x18,
    0x14,
  ], // |q.. n.:.t..1)...|
  ...[
    0x03,
    0x03,
    0x00,
    0x01,
    0x01,
    0x17,
    0x03,
    0x03,
    0x00,
    0x17,
    0x00,
    0x79,
    0x2a,
    0x2d,
    0x44,
    0xf4,
  ], // |...........y*-D.|
  ...[
    0x12,
    0x2d,
    0x7c,
    0xd6,
    0x8c,
    0x7a,
    0x27,
    0x76,
    0xa5,
    0x3a,
    0x6b,
    0xc1,
    0x2d,
    0x40,
    0x8f,
    0x20,
  ], // |.-|..z'v.:k.-@. |
  ...[
    0x8b,
    0x17,
    0x03,
    0x03,
    0x02,
    0x6d,
    0x6e,
    0x16,
    0xf8,
    0x0f,
    0xd2,
    0x67,
    0x3b,
    0xe8,
    0x1a,
    0x95,
  ], // |.....mn....g;...|
  ...[
    0x2a,
    0xce,
    0x16,
    0x7b,
    0x95,
    0x21,
    0x7e,
    0x03,
    0x65,
    0xbf,
    0x01,
    0xce,
    0xe9,
    0x43,
    0x83,
    0xf6,
  ], // |*..{.!~.e....C..|
  ...[
    0x0e,
    0xa9,
    0xd2,
    0xf2,
    0xd1,
    0xa3,
    0x2f,
    0xd4,
    0x55,
    0xd2,
    0x27,
    0x83,
    0x44,
    0x3d,
    0xf9,
    0x72,
  ], // |....../.U.'.D=.r|
  ...[
    0x00,
    0x8d,
    0x41,
    0x44,
    0xeb,
    0x93,
    0xca,
    0x68,
    0x09,
    0xd1,
    0xbd,
    0xf3,
    0x1a,
    0xcc,
    0xa0,
    0x53,
  ], // |..AD...h.......S|
  ...[
    0xa7,
    0x18,
    0x6e,
    0xb7,
    0x27,
    0xd0,
    0xf5,
    0xe1,
    0x08,
    0xd8,
    0x9f,
    0x7b,
    0x37,
    0xbc,
    0x8f,
    0xb9,
  ], // |..n.'......{7...|
  ...[
    0x84,
    0x6d,
    0xe0,
    0x20,
    0xcf,
    0x99,
    0xbf,
    0xc1,
    0x67,
    0xc8,
    0x00,
    0x74,
    0x4c,
    0x76,
    0x3e,
    0x2d,
  ], // |.m. ....g..tLv>-|
  ...[
    0x63,
    0x48,
    0x11,
    0xf1,
    0x75,
    0x30,
    0xab,
    0xa5,
    0x5b,
    0xa2,
    0xcb,
    0x13,
    0xe9,
    0xe0,
    0x65,
    0x36,
  ], // |cH..u0..[.....e6|
  ...[
    0x86,
    0xce,
    0x8b,
    0x64,
    0xf6,
    0xdc,
    0xe1,
    0xb7,
    0x0d,
    0x16,
    0x96,
    0xd1,
    0xec,
    0x4b,
    0x93,
    0xd5,
  ], // |...d.........K..|
  ...[
    0x6c,
    0x10,
    0x0d,
    0xb7,
    0xd8,
    0xa2,
    0x45,
    0xb2,
    0xf0,
    0xe0,
    0xaa,
    0xab,
    0xab,
    0x11,
    0x8d,
    0xd0,
  ], // |l.....E.........|
  ...[
    0x2c,
    0xfc,
    0x20,
    0x35,
    0x99,
    0x1b,
    0xd6,
    0x3b,
    0x72,
    0x6d,
    0x88,
    0x03,
    0x80,
    0x5c,
    0x59,
    0xd4,
  ], // |,. 5...;rm...\Y.|
  ...[
    0x04,
    0x18,
    0xee,
    0x7a,
    0xed,
    0xfe,
    0xfb,
    0x52,
    0xc1,
    0x3c,
    0x93,
    0x95,
    0xe2,
    0x00,
    0x23,
    0x0d,
  ], // |...z...R.<....#.|
  ...[
    0xcc,
    0xc1,
    0x4e,
    0x0a,
    0xfb,
    0x55,
    0x33,
    0x93,
    0x9f,
    0xc8,
    0x31,
    0x33,
    0x29,
    0xf5,
    0x12,
    0x3e,
  ], // |..N..U3...13)..>|
  ...[
    0x39,
    0x62,
    0x62,
    0x27,
    0x05,
    0xcf,
    0xd2,
    0xbe,
    0xbd,
    0x7d,
    0x42,
    0x51,
    0x97,
    0x4f,
    0x71,
    0x95,
  ], // |9bb'.....}BQ.Oq.|
  ...[
    0x10,
    0xf8,
    0xeb,
    0x0f,
    0xd8,
    0xd1,
    0x69,
    0xaa,
    0x22,
    0x13,
    0xa8,
    0xfe,
    0x24,
    0xf6,
    0x87,
    0xa1,
  ], // |......i."...$...|
  ...[
    0x9d,
    0xca,
    0xcb,
    0x8f,
    0x99,
    0x39,
    0x2b,
    0xfb,
    0x99,
    0xd9,
    0x18,
    0x8a,
    0xfa,
    0xfa,
    0x25,
    0x20,
  ], // |.....9+.......% |
  ...[
    0xdf,
    0x6a,
    0xb3,
    0xd1,
    0xac,
    0xce,
    0x56,
    0x8b,
    0x76,
    0x5d,
    0xa9,
    0x46,
    0x1c,
    0x0b,
    0xc7,
    0x57,
  ], // |.j....V.v].F...W|
  ...[
    0x90,
    0x02,
    0x10,
    0x55,
    0x85,
    0x49,
    0x48,
    0x89,
    0xd8,
    0xd6,
    0x4b,
    0x68,
    0x29,
    0xcb,
    0x28,
    0x66,
  ], // |...U.IH...Kh).(f|
  ...[
    0x1c,
    0xd1,
    0x97,
    0xe6,
    0xa0,
    0x10,
    0x90,
    0x63,
    0x83,
    0x96,
    0x33,
    0xee,
    0x5a,
    0x5a,
    0x5b,
    0x66,
  ], // |.......c..3.ZZ[f|
  ...[
    0xca,
    0xb3,
    0x0d,
    0xbe,
    0x6d,
    0x70,
    0xc5,
    0xde,
    0xfd,
    0x78,
    0xc8,
    0xf8,
    0xe1,
    0xc5,
    0x78,
    0xef,
  ], // |....mp...x....x.|
  ...[
    0x07,
    0x2e,
    0x60,
    0x06,
    0x28,
    0x86,
    0xed,
    0xe6,
    0xbd,
    0x7b,
    0x37,
    0x33,
    0x0e,
    0x06,
    0x5e,
    0x06,
  ], // |..`.(....{73..^.|
  ...[
    0xfb,
    0x44,
    0x2b,
    0x96,
    0x16,
    0xfe,
    0x09,
    0x30,
    0xdc,
    0x03,
    0x53,
    0xbc,
    0xc9,
    0xf9,
    0x6f,
    0x1e,
  ], // |.D+....0..S...o.|
  ...[
    0x4b,
    0x79,
    0xa9,
    0xac,
    0xfe,
    0x20,
    0x3f,
    0x12,
    0x58,
    0x48,
    0x0c,
    0x40,
    0xa5,
    0x2f,
    0xf2,
    0x6a,
  ], // |Ky... ?.XH.@./.j|
  ...[
    0xea,
    0x44,
    0x69,
    0x93,
    0x54,
    0x4f,
    0x4d,
    0x6c,
    0x98,
    0x85,
    0xb1,
    0xc5,
    0x6f,
    0x50,
    0x83,
    0xb8,
  ], // |.Di.TOMl....oP..|
  ...[
    0x8a,
    0x20,
    0xe3,
    0xb9,
    0xda,
    0xb7,
    0x7d,
    0xe4,
    0xec,
    0x33,
    0x28,
    0x96,
    0x29,
    0xd7,
    0xdc,
    0xa3,
  ], // |. ....}..3(.)...|
  ...[
    0xd0,
    0x54,
    0x76,
    0xcd,
    0xa6,
    0x99,
    0x17,
    0xe8,
    0x0f,
    0x14,
    0xd2,
    0x7c,
    0x4b,
    0x68,
    0x0a,
    0x80,
  ], // |.Tv........|Kh..|
  ...[
    0x4f,
    0x0b,
    0x2b,
    0xb5,
    0x16,
    0x68,
    0xdc,
    0x25,
    0x42,
    0xb5,
    0x0b,
    0xf7,
    0x13,
    0x6a,
    0xc5,
    0x81,
  ], // |O.+..h.%B....j..|
  ...[
    0xc0,
    0x18,
    0xbc,
    0xfb,
    0x40,
    0x86,
    0xcc,
    0x99,
    0x2e,
    0x70,
    0x2b,
    0x9a,
    0x72,
    0xeb,
    0xbe,
    0x57,
  ], // |....@....p+.r..W|
  ...[
    0xa0,
    0x43,
    0x92,
    0x83,
    0x3b,
    0x7e,
    0xc8,
    0x02,
    0x43,
    0xab,
    0x17,
    0x7a,
    0x73,
    0x87,
    0x1a,
    0xa2,
  ], // |.C..;~..C..zs...|
  ...[
    0x1c,
    0x01,
    0xdb,
    0xb4,
    0x31,
    0xb1,
    0xd9,
    0x44,
    0xf1,
    0xc0,
    0xd9,
    0xde,
    0x27,
    0xbd,
    0x4c,
    0x8b,
  ], // |....1..D....'.L.|
  ...[
    0x1c,
    0xf5,
    0x3d,
    0xdb,
    0xd6,
    0xaa,
    0x98,
    0x7d,
    0x43,
    0xfe,
    0xdd,
    0x64,
    0x85,
    0x8b,
    0xc1,
    0x88,
  ], // |..=....}C..d....|
  ...[
    0xa9,
    0x1e,
    0xf1,
    0x04,
    0x0b,
    0x5d,
    0x3b,
    0xc2,
    0xfd,
    0x3f,
    0xb2,
    0x27,
    0xa7,
    0x28,
    0xd1,
    0x82,
  ], // |.....];..?.'.(..|
  ...[
    0x13,
    0xfb,
    0x85,
    0x46,
    0x77,
    0x78,
    0x50,
    0x45,
    0x1b,
    0x4b,
    0xc0,
    0x75,
    0xf2,
    0x32,
    0x8a,
    0x6d,
  ], // |...FwxPE.K.u.2.m|
  ...[
    0x52,
    0x37,
    0x2e,
    0xb1,
    0x80,
    0xe9,
    0x81,
    0x3b,
    0x60,
    0xc8,
    0x88,
    0x78,
    0x11,
    0x3f,
    0x0f,
    0x96,
  ], // |R7.....;`..x.?..|
  ...[
    0xd1,
    0x4b,
    0x19,
    0x49,
    0x91,
    0xb5,
    0x70,
    0x44,
    0x2d,
    0x62,
    0xa1,
    0x04,
    0x8f,
    0x98,
    0x89,
    0xab,
  ], // |.K.I..pD-b......|
  ...[
    0x75,
    0x1f,
    0x8a,
    0x97,
    0xd5,
    0x28,
    0xdc,
    0x88,
    0x20,
    0x92,
    0x7f,
    0xf2,
    0x90,
    0x16,
    0x1b,
    0xde,
  ], // |u....(.. .......|
  ...[
    0x54,
    0x7c,
    0x5f,
    0x05,
    0x8f,
    0xc9,
    0x70,
    0xa1,
    0xf5,
    0x8c,
    0x99,
    0x09,
    0x43,
    0xab,
    0x09,
    0x73,
  ], // |T|_...p.....C..s|
  ...[
    0xdd,
    0x5e,
    0x62,
    0xc3,
    0x9f,
    0xc8,
    0xe1,
    0xfa,
    0x9e,
    0x98,
    0x65,
    0x18,
    0xb5,
    0x5e,
    0x4e,
    0xf9,
  ], // |.^b.......e..^N.|
  ...[
    0x85,
    0xa4,
    0xcc,
    0xdc,
    0xb8,
    0x12,
    0x1b,
    0xeb,
    0x0a,
    0xbc,
    0xbc,
    0xbd,
    0x1c,
    0x2f,
    0x51,
    0x0e,
  ], // |............./Q.|
  ...[
    0x8f,
    0x55,
    0xf1,
    0x10,
    0x22,
    0x06,
    0xca,
    0xcb,
    0xf2,
    0x97,
    0x54,
    0x63,
    0x1c,
    0x98,
    0x36,
    0x9f,
  ], // |.U..".....Tc..6.|
  ...[
    0x1d,
    0x66,
    0xb0,
    0x17,
    0x03,
    0x03,
    0x00,
    0x99,
    0xf0,
    0x14,
    0x4d,
    0x69,
    0x84,
    0xb3,
    0xca,
    0xd4,
  ], // |.f........Mi....|
  ...[
    0x96,
    0x9c,
    0xe2,
    0x3c,
    0xa4,
    0x55,
    0xf4,
    0xb6,
    0x01,
    0x1f,
    0x1e,
    0x1f,
    0x77,
    0x98,
    0xc4,
    0x84,
  ], // |...<.U......w...|
  ...[
    0x5e,
    0xce,
    0x4c,
    0x0b,
    0xbf,
    0xba,
    0x39,
    0x6b,
    0x36,
    0xa6,
    0x15,
    0x9c,
    0xd1,
    0x90,
    0x87,
    0xd1,
  ], // |^.L...9k6.......|
  ...[
    0x13,
    0x39,
    0x1c,
    0xdd,
    0x86,
    0x0f,
    0xa0,
    0x06,
    0xf7,
    0xfc,
    0xf7,
    0xc9,
    0x10,
    0x4e,
    0x46,
    0x0a,
  ], // |.9...........NF.|
  ...[
    0x03,
    0x12,
    0xa0,
    0xbf,
    0x3e,
    0xf3,
    0x7d,
    0xe6,
    0x1b,
    0xb7,
    0xce,
    0xec,
    0x16,
    0x84,
    0x52,
    0x8e,
  ], // |....>.}.......R.|
  ...[
    0xbc,
    0x9c,
    0x9a,
    0x4f,
    0x2f,
    0xa7,
    0xd9,
    0xaa,
    0xf3,
    0xd6,
    0xbe,
    0x0a,
    0xf8,
    0x39,
    0x2d,
    0x18,
  ], // |...O/........9-.|
  ...[
    0x28,
    0x9e,
    0x35,
    0x6e,
    0x25,
    0x25,
    0x46,
    0x9b,
    0x49,
    0x61,
    0xa6,
    0xee,
    0x6a,
    0x87,
    0xd2,
    0x5f,
  ], // |(.5n%%F.Ia..j.._|
  ...[
    0x54,
    0xe6,
    0xfb,
    0x96,
    0xa3,
    0xe9,
    0x8a,
    0x05,
    0xc2,
    0xfb,
    0x71,
    0x0b,
    0xd7,
    0x13,
    0x2e,
    0x19,
  ], // |T.........q.....|
  ...[
    0xe5,
    0x5c,
    0xa2,
    0xd0,
    0xf4,
    0xb3,
    0x34,
    0x95,
    0xe1,
    0x1d,
    0x24,
    0xef,
    0x33,
    0xa2,
    0x0a,
    0xd5,
  ], // |.\....4...$.3...|
  ...[
    0x65,
    0xb2,
    0x5f,
    0x46,
    0x73,
    0x45,
    0x33,
    0x69,
    0xd6,
    0xc3,
    0xf6,
    0x49,
    0x20,
    0xe2,
    0x00,
    0xbd,
  ], // |e._FsE3i...I ...|
  ...[
    0x16,
    0x17,
    0x03,
    0x03,
    0x00,
    0x35,
    0x89,
    0x2f,
    0x34,
    0x08,
    0x44,
    0x35,
    0x6a,
    0x52,
    0x1a,
    0xfd,
  ], // |.....5./4.D5jR..|
  ...[
    0xe4,
    0xbe,
    0x2b,
    0x0e,
    0x0a,
    0xdd,
    0x2d,
    0xc1,
    0xe7,
    0xe3,
    0x20,
    0x7a,
    0x0a,
    0x3e,
    0x87,
    0x1d,
  ], // |..+...-... z.>..|
  ...[
    0x2b,
    0x64,
    0x87,
    0xc5,
    0x11,
    0x54,
    0x46,
    0x1a,
    0x5c,
    0x89,
    0xe2,
    0x97,
    0x3f,
    0x83,
    0xb2,
    0xb4,
  ], // |+d...TF.\...?...|
  ...[0x04, 0xed, 0xd2, 0xc4, 0x1d, 0x3d, 0x37, 0x1f, 0xe1, 0x62, 0xf2],
]; // |.....=7..b.|
// >>> Flow 3 (client to server)
final finished = [
  ...[
    0x14,
    0x03,
    0x03,
    0x00,
    0x01,
    0x01,
    0x17,
    0x03,
    0x03,
    0x00,
    0x35,
    0x07,
    0x8e,
    0xf6,
    0x0b,
    0x41,
  ], // |..........5....A|
  ...[
    0xbe,
    0x74,
    0x45,
    0x99,
    0x5e,
    0x35,
    0x59,
    0x4f,
    0x2e,
    0x59,
    0xd4,
    0x37,
    0x77,
    0xca,
    0x53,
    0xd4,
  ], // |.tE.^5YO.Y.7w.S.|
  ...[
    0xfd,
    0x33,
    0xbf,
    0xdc,
    0x65,
    0x85,
    0xee,
    0xad,
    0xc5,
    0xd6,
    0x94,
    0x7e,
    0x6e,
    0xe8,
    0x02,
    0xcf,
  ], // |.3..e......~n...|
  ...[
    0x15,
    0xd2,
    0x04,
    0xcb,
    0xe1,
    0x9f,
    0x5e,
    0x94,
    0xdd,
    0x5f,
    0x37,
    0x17,
    0x95,
    0x17,
    0x0c,
    0xb7,
  ], // |......^.._7.....|
  ...[
    0x17,
    0x03,
    0x03,
    0x00,
    0x17,
    0x1f,
    0xaa,
    0xe9,
    0x7d,
    0x34,
    0xdc,
    0x12,
    0xda,
    0x3b,
    0xcb,
    0xdd,
  ], // |........}4...;..|
  ...[
    0x1c,
    0xd3,
    0xb0,
    0xf1,
    0x79,
    0xad,
    0xcc,
    0x66,
    0x06,
    0x64,
    0x69,
    0x21,
    0x17,
    0x03,
    0x03,
    0x00,
  ], // |....y..f.di!....|
  ...[
    0x13,
    0xb7,
    0xc7,
    0xa2,
    0x01,
    0x48,
    0x27,
    0x3a,
    0x44,
    0xe6,
    0xc6,
    0x47,
    0xa9,
    0x19,
    0x5f,
    0xd2,
  ], // |.....H':D..G.._.|
  ...[0xf8, 0x96, 0x98, 0x70],
]; //  |...p|
