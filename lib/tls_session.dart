import "dart:typed_data";
import 'package:collection/collection.dart';

import 'constants.dart'; // Required for listEquals

bool arraybufferEqual(Uint8List buf1, Uint8List buf2) {
  //if (buf1 === buf2) {
  //return true;
  //}

  if (buf1.length != buf2.length) {
    return false;
  }

  var view1 = ByteData.sublistView(buf1);
  var view2 = ByteData.sublistView(buf2);

  for (int i = 0; i < buf1.length; i++) {
    if (view1.getUint8(i) != view2.getUint8(i)) {
      return false;
    }
  }

  return true;
}

// import { hmac } from '@noble/hashes/hmac.js';
// import { hkdf, extract as hkdf_extract, expand as hkdf_expand } from '@noble/hashes/hkdf.js';
// import { sha256, sha384 } from '@noble/hashes/sha2.js';

// import { p256 } from '@noble/curves/nist.js';
// import { ed25519, x25519 } from '@noble/curves/ed25519.js';

// var nobleHashes = { hmac, hkdf, hkdf_extract, hkdf_expand, sha256 };

// import * as crypto from 'crypto';

// import {
//   TLS_CIPHER_SUITES,
//   build_cert_verify_tbs,
//   get_handshake_finished,
//   derive_handshake_traffic_secrets,
//   derive_app_traffic_secrets
// } from './crypto.js';

// import {
//   concatUint8Arrays,
//   arraybufferEqual,
//   arraybufferEqual
// } from './utils.js';

// import * as wire from './wire.js';

//var wire = require('./wire');

/** מינימל-Emitter בסגנון שלך */
// int Emitter(){
//   var listeners = {};
//   return (
//     on: (name, fn){ (listeners[name] = listeners[name] || []).push(fn); },
//     emit: (name){
//       var args = Array.prototype.slice.call(arguments, 1);
//       var arr = listeners[name] || [];
//       for (var i=0;i<arr.length;i++){ try{ arr[i].apply(null, args); }catch(e){} }
//     }
//   );
// }

bool arrOrDefault(a, d) {
  return (a && a.length) ? a.slice(0) : d.slice(0);
}

bool arrOrNull(a) {
  return (a && a.length) ? a.slice(0) : null;
}

// ({Null alpn, Null certificate_authorities,  cipher_suite,  cipher_suites, Null cookie, Null early_data,  extensions, Null heartbeat, Null key_shares,  legacy_compression,  legacy_version, Null max_fragment_length,  message, Null psk_key_exchange_modes,  random, Null renegotiation_info, Null sct,  session_id, Null signature_algorithms, Null signature_algorithms_cert, Null sni, Null status_request, Null supported_groups, Null supported_versions, List<dynamic> unknown, Null use_srtp,  version}) normalizeHello(hello) {
//   var out = (
//     // Basics
//     message: hello.message,                    // 'client_hello' | 'server_hello'
//     legacy_version: hello.legacy_version,      // 0x0303
//     version: hello.version ?? hello.version_hint ?? null,
//     random: hello.random ?? null,              // Uint8List(32)
//     session_id: hello.session_id ?? null,      // Uint8List

//     // Negotiation fields
//     cipher_suites: hello.cipher_suites ?? null, // ClientHello array
//     cipher_suite: hello.cipher_suite ?? null,   // ServerHello selected
//     legacy_compression: hello.legacy_compression ?? null,

//     // Commonly used extensions (flattened)
//     sni: null,                        // string
//     alpn: null,                       // string[]
//     key_shares: null,                 // Client: array of {group, key_exchange}; Server: {group, key_exchange}
//     supported_versions: null,         // Client: number[]; Server: number
//     signature_algorithms: null,       // number[]
//     supported_groups: null,           // number[]

//     // TLS 1.2 / misc
//     renegotiation_info: null,         // Uint8List
//     status_request: null,             // raw/decoded if available
//     max_fragment_length: null,        // number or enum
//     signature_algorithms_cert: null,  // number[]
//     certificate_authorities: null,    // raw/decoded if available
//     sct: null,                        // SignedCertificateTimestamp list (raw/decoded)
//     heartbeat: null,                  // heartbeat mode
//     use_srtp: null,                   // SRTP profiles

//     // TLS 1.3 specific
//     cookie: null,                     // Uint8List
//     early_data: null,                 // true/params if present
//     psk_key_exchange_modes: null,     // number[]

//     // Raw list of extensions
//     extensions: hello.extensions ?? null,

//     // Bucket for anything unmapped
//     unknown: []
//   );

//   if (!hello.extensions) {
//     return out;
//   }

//   for (var i = 0; i < hello.extensions.length; i++) {
//     var e = hello.extensions[i];
//     var val = (e.value != undefined && e.value != null) ? e.value : null;

//     switch (e.name) {
//       case 'SERVER_NAME':
//         out.sni = val; // string
//         break;

//       case 'ALPN':
//         out.alpn = val; // string[]
//         break;

//       case 'KEY_SHARE':
//         out.key_shares = val; // client: array, server: object
//         break;

//       case 'SUPPORTED_VERSIONS':
//         out.supported_versions = val; // array or number
//         break;

//       case 'SIGNATURE_ALGORITHMS':
//         out.signature_algorithms = val; // number[]
//         break;

//       case 'SUPPORTED_GROUPS':
//         out.supported_groups = val; // number[]
//         break;

//       // ---- TLS 1.2 & misc ----
//       case 'RENEGOTIATION_INFO':
//         out.renegotiation_info = val; // Uint8List
//         break;

//       case 'STATUS_REQUEST':
//         out.status_request = val; // currently raw unless a decoder is added
//         break;

//       case 'MAX_FRAGMENT_LENGTH':
//         out.max_fragment_length = val; // number/enum (decoder not implemented yet)
//         break;

//       case 'SIGNATURE_ALGORITHMS_CERT':
//         out.signature_algorithms_cert = val; // number[]
//         break;

//       case 'CERTIFICATE_AUTHORITIES':
//         out.certificate_authorities = val; // raw list unless decoder added
//         break;

//       case 'SCT':
//         out.sct = val; // raw/decoded SCT list
//         break;

//       case 'HEARTBEAT':
//         out.heartbeat = val; // heartbeat mode
//         break;

//       case 'USE_SRTP':
//         out.use_srtp = val; // SRTP params
//         break;

//       // ---- TLS 1.3 ----
//       case 'COOKIE':
//         out.cookie = val; // Uint8List
//         break;

//       case 'EARLY_DATA':
//         out.early_data = (val== null) ? true : val; // presence indicates support
//         break;

//       case 'PSK_KEY_EXCHANGE_MODES':
//         out.psk_key_exchange_modes = val; // number[]
//         break;

//       default:
//         out.unknown.push(e);
//     }
//   }

//    // --- פוסט-פרוסס: השלמות ל-1.2 כשאין ext SUPPORTED_VERSIONS ---
//   if (out.supported_versions == null) {
//     if (out.message== 'client_hello' && typeof out.legacy_version== 'number') {
//       // ב-1.2 הקליינט לא שולח ext, נשתול מערך עם הגרסה ה"מורשת" (לרוב 0x0303)
//       out.supported_versions = [out.legacy_version|0];
//     } else if (out.message== 'server_hello' && typeof out.legacy_version== 'number') {
//       // בסרבר: הגרסה הנבחרת נמצאת בשדה הישן; שמור גם ב-version
//       if (out.version == null) out.version = out.legacy_version|0;
//       out.supported_versions = out.version; // שמור סכימה: בסרבר זה "number"
//     }
//   }

//   // גם אם אין KEY_SHARE ב-1.2, נרצה אינדיקציה ריקה במקום null (קוד downstream נקי יותר)
//   if (out.key_shares == null && out.message== 'client_hello') {
//     out.key_shares = []; // ב-1.2 ה-ECDHE יבוא ב-ServerKeyExchange, לא כאן
//   }

//   return out;
// }

// function normalizeOptions(opts){
//   opts = opts || {};
//   var out = (
//     minVersion: opts.minVersion || null,
//     maxVersion: opts.maxVersion || null,

//     cipherPreference: arrOrDefault(opts.cipherPreference, null),
//     groupPreference:  arrOrDefault(opts.groupPreference,  null),
//     sigAlgPreference: arrOrDefault(opts.sigAlgPreference, null),

//     ALPNProtocols:    arrOrNull(opts.ALPNProtocols),

//     requestCert: !!opts.requestCert,
//     rejectUnauthorized: !!opts.rejectUnauthorized,

//     secureContext: opts.secureContext || null,
//     isServer: !!opts.isServer
//   );

//   // ודא min<=max
//   if (out.minVersion > out.maxVersion){
//     var t = out.minVersion; out.minVersion = out.maxVersion; out.maxVersion = t;
//   }

//   return out;
// }

/// A class representing a TLS 1.3/1.2 Session
class TLSSession {
  late final TLSHandshakeContext context;
  final Emitter ev = Emitter();

  // The Factory constructor replaces the "instanceof" check
  factory TLSSession([Map<String, dynamic>? options]) {
    return TLSSession._internal(options ?? {});
  }

  // Private named constructor
  TLSSession._internal(Map<String, dynamic> options) {
    context = TLSHandshakeContext(
      isServer: options['isServer'] == true,
      sniCallback: options['SNICallback'],
    );

    // Initialize session-specific logic here
  }
}

/// Represents the internal state of a TLS 1.3/1.2 handshake.
class TLSHandshakeContext {
  // --- General State ---
  String state = 'new'; // 'new' | 'negotiating' | 'encrypted' | 'closed'
  final bool isServer;
  final Function? sniCallback;

  // --- LOCAL (Our capabilities) ---
  List<int> localVersions = [];
  List<int> localCipherSuites = [];
  List<String> localAlpns = [];
  List<int> localGroups = [];
  List<int> localSignatureAlgorithms = [];
  List<Map<String, dynamic>> localExtensions = [];

  Uint8List? localRandom;
  Uint8List? localKeySharePublic;
  Uint8List? localKeySharePrivate;

  // --- REMOTE (Peer's offers) ---
  List<int> remoteVersions = [];
  List<int> remoteCipherSuites = [];
  List<String> remoteAlpns = [];
  List<int> remoteGroups = [];
  List<int> remoteSignatureAlgorithms = [];
  List<dynamic> remoteExtensions = [];
  List<dynamic> remoteKeyShares = [];

  String? remoteSni;
  Uint8List? remoteSessionId;
  Uint8List? remoteRandom;

  // --- SELECTED (Negotiated results) ---
  int? selectedVersion;
  int? selectedCipherSuite;
  String? selectedAlpn;
  int? selectedGroup;
  int? selectedSignatureAlgorithm;
  List<dynamic> selectedExtensions = [];
  String? selectedSni;
  Uint8List? selectedSessionId; // TLS 1.2 legacy support

  // --- Cryptography & Secrets ---
  /// Handshake transcript (raw bytes of handshake messages)
  /// Necessary for calculating the Finished HMAC and CertificateVerify.
  List<Uint8List> transcript = [];

  Uint8List? ecdheSharedSecret;
  Uint8List? handshakeSecret;

  // Traffic Secrets
  Uint8List? clientHandshakeTrafficSecret;
  Uint8List? serverHandshakeTrafficSecret;
  Uint8List? clientAppTrafficSecret;
  Uint8List? serverAppTrafficSecret;

  // Certificates
  List<Uint8List>? localCertChain;
  List<Uint8List>? remoteCertChain;
  dynamic
  certPrivateKey; // Type depends on your crypto library (e.g., ECPrivateKey)

  // --- Handshake Progress Tracking ---
  bool helloSent = false;
  bool encryptedExtsSent = false;
  bool certSent = false;
  bool certVerifySent = false;
  bool finishedSent = false;

  int messageSentSeq = 0;

  Uint8List? remoteFinished;
  Uint8List? expectedRemoteFinished;
  bool remoteFinishedOk = false;

  TLSHandshakeContext({required this.isServer, this.sniCallback});
}

// Simple placeholder for your Emitter logic
class Emitter {
  final Map<String, List<Function>> _listeners = {};
  void on(String name, Function fn) => (_listeners[name] ??= []).add(fn);
  void emit(String name, [dynamic data]) =>
      _listeners[name]?.forEach((fn) => fn(data));
}

int setContext(Map<String, dynamic> options) {
  bool hasChanged = false;
  Map<String, dynamic> paramsToSet = {};

  final context = TLSHandshakeContext(isServer: true);

  // 1. Update Fields & Change Detection
  // We use a helper pattern to reduce the 500 lines of 'if' statements
  void updateField<T>(String key, T? newValue, {bool isBuffer = false}) {
    // if (!options.containsKey(key)) return;

    // var currentValue = _getFieldByName(key);
    // bool changed = isBuffer
    //     ? !buffersEqual(currentValue, newValue)
    //     : currentValue != newValue;

    // if (changed) {
    //   _setFieldByName(key, newValue);
    //   hasChanged = true;
    // }
  }

  // Map the JS logic to Dart update calls
  updateField('local_versions', options['local_versions'], isBuffer: true);
  updateField('remote_versions', options['remote_versions'], isBuffer: true);
  updateField('selected_version', options['selected_version']);
  updateField('selected_cipher_suite', options['selected_cipher_suite']);
  updateField('selected_group', options['selected_group']);
  updateField(
    'remote_key_shares',
    options['remote_key_shares'],
    isBuffer: true,
  );
  updateField('remote_sni', options['remote_sni']);
  updateField(
    'ecdhe_shared_secret',
    options['ecdhe_shared_secret'],
    isBuffer: true,
  );
  // ... (Repeat for other critical fields like certs and secrets)

  if (!hasChanged) return 0;

  // 2. Negotiation Logic (Selection)

  // == Version Negotiation ==
  // if (context.selectedVersion == null &&
  //     context.localVersions.isNotEmpty &&
  //     context.remoteVersions.isNotEmpty) {
  //   for (var v in context.localVersions) {
  //     if (context.remoteVersions.contains(v)) {
  //       context.selectedVersion = v;
  //       break;
  //     }
  //   }
  // }

  // // == Cipher Suite Negotiation ==
  // if (context.selectedCipherSuite == null &&
  //     context.localCipherSuites.isNotEmpty &&
  //     context.remoteCipherSuites.isNotEmpty) {
  //   for (var cs in context.localCipherSuites) {
  //     if (context.remoteCipherSuites.contains(cs)) {
  //       context.selectedCipherSuite = cs;
  //       break;
  //     }
  //   }
  // }

  // // == Group Selection & Key Exchange (ECDHE) ==
  // if (context.selectedGroup == null) {
  //   if (context.selectedVersion == TLS_VERSION_1_3) {
  //     for (var grp in context.localGroups) {
  //       var match = context.remoteKeyShares.firstWhereOrNull(
  //         (ent) => ent['group'] == grp,
  //       );
  //       if (match != null) {
  //         context.selectedGroup = grp;
  //         paramsToSet['remote_key_share_selected_public'] =
  //             match['pubkey'] ?? match['key_exchange'];
  //         break;
  //       }
  //     }
  //   } else if (context.selectedVersion == TLS_VERSION_1_2) {
  //     for (var grp in context.localGroups) {
  //       if (context.remoteGroups.contains(grp)) {
  //         context.selectedGroup = grp;
  //         break;
  //       }
  //     }
  //   }
  // }

  // // 3. Cryptographic Key Generation (Simplified for brevity)
  // if (context.selectedGroup != null && context.localKeySharePrivate == null) {
  //   if (context.selectedGroup == 0x001d) {
  //     // X25519
  //     final keyPair = x25519.generateKeyPair(); // Assume your crypto lib
  //     context.localKeySharePrivate = keyPair.privateKey;
  //     context.localKeySharePublic = keyPair.publicKey;

  //     // If we already have the remote public key, compute shared secret
  //     var remotePubKey = paramsToSet['remote_key_share_selected_public'];
  //     if (remotePubKey != null) {
  //       context.ecdheSharedSecret = x25519.getSharedSecret(
  //         context.localKeySharePrivate!,
  //         remotePubKey,
  //       );
  //     }
  //   }
  // }

  // // 4. State Transitions & Message Building
  // bool canSendHello =
  //     !context.helloSent &&
  //     context.selectedVersion != null &&
  //     context.selectedCipherSuite != null;

  // if (canSendHello) {
  //   context.localRandom ??= crypto.getRandomBytes(32);

  //   var helloMessage = wire.buildMessage({
  //     'type': 'server_hello',
  //     'version': context.selectedVersion,
  //     'random': context.localRandom,
  //     'cipher_suite': context.selectedCipherSuite,
  //     'extensions': _buildServerHelloExtensions(),
  //   });

  //   context.transcript.add(helloMessage);
  //   context.helloSent = true;
  //   ev.emit('message', {'type': 'hello', 'data': helloMessage});
  // }

  // // 5. TLS 1.3 Handshake Secret Derivation
  // if (context.selectedVersion == wire.TLS_VERSION_1_3 &&
  //     context.ecdheSharedSecret != null &&
  //     context.handshakeSecret == null) {
  //   var hashType = TLS_CIPHER_SUITES[context.selectedCipherSuite!]?.hash;
  //   var secrets = derive_andshake_trafficSecrets(
  //     hashType,
  //     context.ecdheSharedSecret!,
  //     concatUint8Lists(context.transcript),
  //   );

  //   context.handshakeSecret = secrets.handshakeSecret;
  //   context.clientHandshakeTrafficSecret = secrets.clientHandshakeSecret;
  //   context.serverHandshakeTrafficSecret = secrets.serverHandshakeSecret;
  // }

  // return 1; // Success/Changed
}

TLSSession fromOption(options) {
  // if (!(this is TLSSession)) return new TLSSession(options);
  // options = options;

  // var ev = Emitter();

  // final context = TLSHandshakeContext(isServer: true);

  // setContext(dynamic) {}

  // void processIncomingMessage(Uint8List data) async {
  //   // Assuming 'wire' is an object/class with these static methods/constants
  //   final message = wire.parseMessage(data);

  //   if (message.type == wire.TLS_MESSAGE_TYPE.CLIENT_HELLO ||
  //       message.type == wire.TLS_MESSAGE_TYPE.SERVER_HELLO) {
  //     final hello = wire.parseHello(message.type, message.body);
  //     final info = normalizeHello(hello);

  //     // In TLS, the transcript is the raw bytes of the handshake messages
  //     context.transcript.add(data);

  //     setContext((
  //       remoteRandom: info.random,
  //       remoteSni: info.sni,
  //       remoteSessionId: info.sessionId,
  //       remoteCipherSuites: List<int>.from(info.cipherSuites ?? []),
  //       remoteAlpns: List<String>.from(info.alpn ?? []),
  //       remoteKeyShares: info.keyShares,
  //       remoteVersions: info.supportedVersions,
  //       remoteSignatureAlgorithms: info.signatureAlgorithms,
  //       remoteGroups: info.supportedGroups,
  //       remoteExtensions: info.extensions,
  //     ));

  //     ev.emit('hello');

  //     // Handle SNI Callback (likely asynchronous in Dart)
  //     if (context.sniCallback != null) {
  //       try {
  //         // In Dart, callbacks often use Futures instead of (err, result)
  //         final creds = await context.sniCallback!(context.remoteSni);
  //         if (creds != null) {
  //           setContext((
  //             localCertChain: creds.certificateChain,
  //             certPrivateKey: creds.privateKey,
  //           ));
  //         }
  //       } catch (e) {
  //         // print('No TLS credentials for ${context.remoteSni}: $e');
  //       }
  //     }
  //   } else if (message.type == wire.TLS_MESSAGE_TYPE.FINISHED) {
  //     setContext((remoteFinished: message.body));
  //   }
  // }

  // Helper to compare Uint8List or List contents
  bool buffersEqual(dynamic a, dynamic b) {
    if (a == null || b == null) return a == b;
    if (a is! List || b is! List) return a == b;
    return const IterableEquality().equals(a, b);
  }

  throw UnimplementedError("UnimplementedError");
}

// export default TLSSession;
