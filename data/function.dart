/* ============================ Binary read helpers ============================ */
import 'dart:convert';
import 'dart:typed_data';

enum TLS_VERSION {
  TLS1_0(0x0301),
  TLS1_1(0x0302),
  TLS1_2(0x0303),
  TLS1_3(0x0304);

  final int value;

  const TLS_VERSION(this.value);
}

enum TLS_MESSAGE_TYPE {
  CLIENT_HELLO(1),
  SERVER_HELLO(2),
  NEW_SESSION_TICKET(4),
  END_OF_EARLY_DATA(5),
  ENCRYPTED_EXTENSIONS(8),
  CERTIFICATE(11),
  SERVER_KEY_EXCHANGE(12),
  CERTIFICATE_REQUEST(13),
  SERVER_HELLO_DONE(14),
  CERTIFICATE_VERIFY(15),
  CLIENT_KEY_EXCHANGE(16),
  FINISHED(20),
  KEY_UPDATE(24),
  MESSAGE_HASH(254); // HRR flow marker

  const TLS_MESSAGE_TYPE(this.value);
  final int value;
}

enum TLS_EXT {
  SERVER_NAME(0),
  MAX_FRAGMENT_LENGTH(1),
  STATUS_REQUEST(5),
  SUPPORTED_GROUPS(10),
  SIGNATURE_ALGORITHMS(13),
  USE_SRTP(14),
  HEARTBEAT(15),
  ALPN(16),
  SCT(18),
  CLIENT_CERT_TYPE(19),
  SERVER_CERT_TYPE(20),
  PADDING(21),
  PRE_SHARED_KEY(41),
  EARLY_DATA(42),
  SUPPORTED_VERSIONS(43),
  COOKIE(44),
  PSK_KEY_EXCHANGE_MODES(45),
  CERTIFICATE_AUTHORITIES(47),
  OID_FILTERS(48),
  POST_HANDSHAKE_AUTH(49),
  SIGNATURE_ALGORITHMS_CERT(50),
  KEY_SHARE(51),
  RENEGOTIATION_INFO(0xFF01);

  const TLS_EXT(this.value);

  final int value;
}

Uint8List r_u8(Uint8List buf, int off) {
  return Uint8List.fromList([buf[off++] >>> 0, off]);
}
/* =============================== Small utils ============================== */

Uint8List toU8(x) {
  if (x == null) return Uint8List(0);
  if (x is Uint8List) return x;
  if (x is String) return utf8.encode(x);
  return Uint8List(0);
}

/* ============================ Binary read helpers ============================ */

(int, int) r_u16(buf, off) {
  var v = ((buf[off] << 8) | buf[off + 1]) >>> 0;
  return (v, off + 2);
}

(int, int) r_u24(buf, off) {
  var v = ((buf[off] << 16) | (buf[off + 1] << 8) | buf[off + 2]) >>> 0;
  return (v, off + 3);
}

(Uint8List, int) r_bytes(Uint8List buf, int off, int n) {
  // חיתוך אמיתי מתוך Uint8Array
  Uint8List slice = buf.sublist(off, off + n);
  return (slice, off + n);
}

/* ================================= Vectors ================================= */
int veclen(int lenBytes, Uint8List inner) {
  var out, off = 0;

  if (lenBytes == 1) {
    out = Uint8List(1 + inner.length);
    off = w_u8(out, off, inner.length);
    off = w_bytes(out, off, inner);
    return out;
  }

  if (lenBytes == 2) {
    out = Uint8List(2 + inner.length);
    off = w_u16(out, off, inner.length);
    off = w_bytes(out, off, inner);
    return out;
  }

  if (lenBytes == 3) {
    out = Uint8List(3 + inner.length);
    off = w_u24(out, off, inner.length);
    off = w_bytes(out, off, inner);
    return out;
  }

  throw Exception('veclen only supports 1/2/3');
}

/* ============================ Binary write helpers ============================ */
int w_u8(Uint8List buf, int off, int v) {
  buf[off++] = v & 0xFF;
  return off;
}

int w_u16(Uint8List buf, int off, int v) {
  buf[off++] = (v >>> 8) & 0xFF;
  buf[off++] = v & 0xFF;
  return off;
}

int w_u24(Uint8List buf, int off, int v) {
  buf[off++] = (v >>> 16) & 0xFF;
  buf[off++] = (v >>> 8) & 0xFF;
  buf[off++] = v & 0xFF;
  return off;
}

int w_bytes(Uint8List buf, int off, Uint8List b) {
  buf.setRange(off, off + b.length, b);
  return off + b.length;
}

bool isVec2(u8) {
  if (u8 is! Uint8List || u8.length < 2) return false;
  var len = (u8[0] << 8) | u8[1];
  return u8.length == 2 + len;
}
