import 'dart:typed_data';

import '../cipher/aes_gcm.dart' as aes_gcm;

class TLS13RecordLayer {
  Uint8List key;
  Uint8List iv;

  int sequenceNumber = 0;

  TLS13RecordLayer({required this.key, required this.iv});

  /// XOR sequence number with IV to produce nonce
  Uint8List _buildNonce() {
    final nonce = Uint8List.fromList(iv);

    for (int i = 0; i < 8; i++) {
      nonce[nonce.length - 1 - i] ^= (sequenceNumber >> (8 * i)) & 0xff;
    }

    return nonce;
  }

  /// TLS AAD = record header
  Uint8List _buildAAD(int length) {
    final aad = Uint8List(5);

    aad[0] = 23; // application_data
    aad[1] = 0x03;
    aad[2] = 0x03;
    aad[3] = (length >> 8) & 0xff;
    aad[4] = length & 0xff;

    return aad;
  }

  /// Encrypt TLS record
  Uint8List encryptRecord(Uint8List plaintext, int contentType) {
    /// build TLSInnerPlaintext
    final inner = Uint8List(plaintext.length + 1);

    inner.setRange(0, plaintext.length, plaintext);
    inner[inner.length - 1] = contentType;

    final nonce = _buildNonce();

    final ciphertext = aes_gcm.encrypt(
      key,
      inner,
      nonce,
      _buildAAD(inner.length + 16),
    );

    final out = Uint8List(5 + ciphertext.length);

    out[0] = 23;
    out[1] = 0x03;
    out[2] = 0x03;

    final length = ciphertext.length;

    out[3] = (length >> 8) & 0xff;
    out[4] = length & 0xff;

    out.setRange(5, out.length, ciphertext);

    sequenceNumber++;

    return out;
  }

  /// Decrypt TLS record
  Uint8List decryptRecord(Uint8List record) {
    final length = (record[3] << 8) | record[4];

    final ciphertext = record.sublist(5, 5 + length);

    final nonce = _buildNonce();

    final plaintext = aes_gcm.decrypt(
      key,
      ciphertext,
      nonce,
      record.sublist(0, 5),
    );

    sequenceNumber++;

    /// remove inner content type
    return plaintext.sublist(0, plaintext.length - 1);
  }
}
