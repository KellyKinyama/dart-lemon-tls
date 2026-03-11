import 'dart:typed_data';
import 'package:crypto/crypto.dart' as crypto;
import 'hkdf.dart';

class TLS13Label {
  static const derived = "derived";

  static const clientHandshakeTraffic = "c hs traffic";
  static const serverHandshakeTraffic = "s hs traffic";

  static const clientApplicationTraffic = "c ap traffic";
  static const serverApplicationTraffic = "s ap traffic";

  static const finished = "finished";

  static const key = "key";
  static const iv = "iv";
}

class TLS13KeySchedule {
  final crypto.Hash hash;
  final int hashLength;

  late Uint8List earlySecret;
  late Uint8List handshakeSecret;
  late Uint8List masterSecret;

  TLS13KeySchedule(this.hash) : hashLength = hash.convert([]).bytes.length;

  /// Step 1
  /// early_secret = HKDF-Extract(0, 0)
  void initialize() {
    earlySecret = hkdfExtract(hash, Uint8List(0), salt: Uint8List(hashLength));
  }

  /// Step 2
  /// handshake_secret = HKDF-Extract(DeriveSecret(early,"derived",""), ecdhe)
  void deriveHandshakeSecret(Uint8List ecdheSecret) {
    final derived = deriveSecret(
      hash,
      secret: earlySecret,
      label: TLS13Label.derived,
      transcriptHash: Uint8List(0),
    );

    handshakeSecret = hkdfExtract(hash, ecdheSecret, salt: derived);
  }

  /// Step 3
  /// master_secret = HKDF-Extract(DeriveSecret(handshake,"derived",""), 0)
  void deriveMasterSecret() {
    final derived = deriveSecret(
      hash,
      secret: handshakeSecret,
      label: TLS13Label.derived,
      transcriptHash: Uint8List(0),
    );

    masterSecret = hkdfExtract(hash, Uint8List(0), salt: derived);
  }
}

// Handshake Traffic Secrets
Uint8List clientHandshakeTrafficSecret(
  Uint8List handshakeSecret,
  Uint8List transcriptHash,
  int hashLength,
) {
  return deriveSecret(
    crypto.sha256,
    secret: handshakeSecret,
    label: TLS13Label.clientHandshakeTraffic,
    transcriptHash: transcriptHash,
    // hashLength,
  );
}

Uint8List serverHandshakeTrafficSecret(
  Uint8List handshakeSecret,
  Uint8List transcriptHash,
  int hashLength,
) {
  return deriveSecret(
    crypto.sha256,
    secret: handshakeSecret,
    label: TLS13Label.serverHandshakeTraffic,
    transcriptHash: transcriptHash,
    // hashLength,
  );
}

// Application Traffic Secrets
Uint8List clientApplicationTrafficSecret(
  Uint8List masterSecret,
  Uint8List transcriptHash,
  int hashLength,
) {
  return deriveSecret(
    crypto.sha256,
    secret: masterSecret,
    label: TLS13Label.clientHandshakeTraffic,
    transcriptHash: transcriptHash,
    // hashLength,
  );
}

Uint8List serverApplicationTrafficSecret(
  Uint8List masterSecret,
  Uint8List transcriptHash,
  int hashLength,
) {
  return deriveSecret(
    crypto.sha256,
    secret: masterSecret,
    label: TLS13Label.serverApplicationTraffic,
    transcriptHash: transcriptHash,
    // hashLength,
  );
}
// Deriving Encryption Keys

// Each traffic secret produces:

// key
// iv
// Key
Uint8List deriveKey(Uint8List trafficSecret, int keyLength) {
  return hkdfExpandLabel(
    crypto.sha256,
    secret: trafficSecret,
    label: TLS13Label.key,
    context: Uint8List(0),
    length: keyLength,
  );
}

// IV
Uint8List deriveIV(Uint8List trafficSecret, int ivLength) {
  return hkdfExpandLabel(
    crypto.sha256,
    secret: trafficSecret,
    label: TLS13Label.iv,
    context: Uint8List(0),
    length: ivLength,
  );
}
// Finished Key

// Used to verify handshake integrity.

Uint8List deriveFinishedKey(Uint8List baseSecret, int hashLength) {
  return hkdfExpandLabel(
    crypto.sha256,
    secret: baseSecret,
    label: TLS13Label.finished,
    context: Uint8List(0),
    length: hashLength,
  );
}

Uint8List deriveSecret(
  crypto.Hash hash, {
  required Uint8List secret,
  required String label,
  required Uint8List transcriptHash,
}) {
  return hkdfExpandLabel(
    hash,
    secret: secret,
    context: transcriptHash,
    label: label,
    length: hash.convert([]).bytes.length,
  );
}
