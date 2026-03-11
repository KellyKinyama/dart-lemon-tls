import 'dart:typed_data';
import 'package:crypto/crypto.dart' as crypto;

import 'crypto/key_schedule.dart';

// Handshake States
enum TLSHandshakeState {
  initial,

  clientHelloSent,

  serverHelloReceived,

  handshakeKeysDerived,

  encryptedExtensionsReceived,

  certificateReceived,

  certificateVerified,

  finishedReceived,

  applicationKeysDerived,

  connected,
}

class TLS13HandshakeContext {
  final crypto.Hash hash;

  /// transcript hash buffer
  final BytesBuilder _transcript = BytesBuilder();

  /// key schedule
  final TLS13KeySchedule keySchedule;

  /// traffic secrets
  Uint8List? clientHandshakeTrafficSecret;
  Uint8List? serverHandshakeTrafficSecret;

  Uint8List? clientApplicationTrafficSecret;
  Uint8List? serverApplicationTrafficSecret;

  /// encryption keys
  Uint8List? clientHandshakeKey;
  Uint8List? clientHandshakeIV;

  Uint8List? serverHandshakeKey;
  Uint8List? serverHandshakeIV;

  Uint8List? clientAppKey;
  Uint8List? clientAppIV;

  Uint8List? serverAppKey;
  Uint8List? serverAppIV;

  /// handshake state
  TLSHandshakeState state = TLSHandshakeState.initial;

  TLS13HandshakeContext(this.hash) : keySchedule = TLS13KeySchedule(hash) {
    keySchedule.initialize();
  }

  /// add handshake message to transcript
  void addHandshake(Uint8List handshakeMessage) {
    _transcript.add(handshakeMessage);
  }

  /// current transcript hash
  Uint8List transcriptHash() {
    return Uint8List.fromList(hash.convert(_transcript.toBytes()).bytes);
  }

  /// called after ECDHE shared secret is computed
  void deriveHandshakeSecrets(Uint8List sharedSecret) {
    keySchedule.deriveHandshakeSecret(sharedSecret);

    final th = transcriptHash();

    clientHandshakeTrafficSecret = clientHandshakeTrafficSecretFunc(
      hash,
      handshakeSecret: keySchedule.handshakeSecret,
      transcriptHash: th,
    );

    serverHandshakeTrafficSecret = serverHandshakeTrafficSecretFunc(
      hash,
      handshakeSecret: keySchedule.handshakeSecret,
      transcriptHash: th,
    );

    clientHandshakeKey = deriveKey(
      // hash,
      /*trafficSecret:*/ clientHandshakeTrafficSecret!,
      /*keyLength:*/ 16,
    );

    clientHandshakeIV = deriveIV(
      // hash,
      /*trafficSecret:*/ clientHandshakeTrafficSecret!,
      /*ivLength:*/ 12,
    );

    serverHandshakeKey = deriveKey(
      // hash,
      /*trafficSecret:*/ serverHandshakeTrafficSecret!,
      /*keyLength:*/ 16,
    );

    serverHandshakeIV = deriveIV(
      // hash,
      /*trafficSecret:*/ serverHandshakeTrafficSecret!,
      /*ivLength:*/ 12,
    );

    state = TLSHandshakeState.handshakeKeysDerived;
  }

  /// derive application traffic secrets after Finished
  void deriveApplicationSecrets() {
    keySchedule.deriveMasterSecret();

    final th = transcriptHash();

    clientApplicationTrafficSecret = clientApplicationTrafficSecretFunc(
      hash,
      masterSecret: keySchedule.masterSecret,
      transcriptHash: th,
    );

    serverApplicationTrafficSecret = serverApplicationTrafficSecretFunc(
      hash,
      masterSecret: keySchedule.masterSecret,
      transcriptHash: th,
    );

    clientAppKey = deriveKey(
      // hash,
      clientApplicationTrafficSecret!,
      16,
    );

    clientAppIV = deriveIV(
      // hash,
      /*trafficSecret:*/ clientApplicationTrafficSecret!,
      /*ivLength:*/ 12,
    );

    serverAppKey = deriveKey(
      // hash,
      /*trafficSecret:*/ serverApplicationTrafficSecret!,
      /*keyLength:*/ 16,
    );

    serverAppIV = deriveIV(
      // hash,
      /*trafficSecret:*/ serverApplicationTrafficSecret!,
      /*ivLength:*/ 12,
    );

    state = TLSHandshakeState.applicationKeysDerived;
  }
}

// Handshake Traffic Secrets
Uint8List clientHandshakeTrafficSecretFunc(
  crypto.Hash hash, {
  required Uint8List handshakeSecret,
  required Uint8List transcriptHash,
}) {
  return deriveSecret(
    hash,
    secret: handshakeSecret,
    label: TLS13Label.clientHandshakeTraffic,
    transcriptHash: transcriptHash,
  );
}

Uint8List serverHandshakeTrafficSecretFunc(
  crypto.Hash hash, {
  required Uint8List handshakeSecret,
  required Uint8List transcriptHash,
}) {
  return deriveSecret(
    hash,
    secret: handshakeSecret,
    label: TLS13Label.serverHandshakeTraffic,
    transcriptHash: transcriptHash,
  );
}

// Application Traffic Secrets
Uint8List clientApplicationTrafficSecretFunc(
  crypto.Hash hash, {
  required Uint8List masterSecret,
  required Uint8List transcriptHash,
}) {
  return deriveSecret(
    hash,
    secret: masterSecret,
    label: TLS13Label.clientApplicationTraffic,
    transcriptHash: transcriptHash,
  );
}

Uint8List serverApplicationTrafficSecretFunc(
  crypto.Hash hash, {
  required Uint8List masterSecret,
  required Uint8List transcriptHash,
}) {
  return deriveSecret(
    hash,
    secret: masterSecret,
    label: TLS13Label.serverApplicationTraffic,
    transcriptHash: transcriptHash,
  );
}
