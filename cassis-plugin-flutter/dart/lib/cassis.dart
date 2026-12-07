/// cassis-plugin for Flutter wallets: the generated bindings, plus the
/// hooks of a wallet as one class instead of seven closures.
///
/// Written against the names flutter_rust_bridge 2.13 generates; check
/// it after the first `flutter_rust_bridge_codegen generate`.
library;

import 'src/rust/api/hooks.dart';
import 'src/rust/api/plugin.dart';
import 'src/rust/api/types.dart';

export 'src/rust/api/hooks.dart';
export 'src/rust/api/plugin.dart';
export 'src/rust/api/types.dart';
export 'src/rust/frb_generated.dart' show RustLib;

/// Thrown by an [HtlcWallet] method to say what the plugin should do
/// next: [HookError.invalid] (never retried), [HookError.notYet] (asked
/// again later). Anything else thrown is [HookError.failed] (may be
/// retried).
class HookException implements Exception {
  HookException(this.error);

  final HookError error;

  @override
  String toString() => 'HookException($error)';
}

/// The wallet's money on one network, as cassis-plugin's `HtlcWallet`
/// documents each hook. Called any number at once, and again after a
/// restart: each must be safe to repeat.
abstract class HtlcWallet {
  /// Where payers lock the HTLC of an invoice: the wallet's claim key,
  /// or a hold invoice for `paymentHash` on Lightning.
  Future<String> receiveTarget(
      String paymentHash, BigInt amountMsat, BigInt expiry);

  /// The invoice of `paymentHash` will not be paid.
  Future<void> cancelReceive(String paymentHash);

  /// Check an incoming HTLC is real, unspent, and locked as it says.
  Future<void> verifyIncoming(HtlcInfo htlc);

  /// Claim a verified incoming HTLC with `preimage` (hex).
  Future<void> claimIncoming(HtlcInfo htlc, String preimage);

  /// Lock the first HTLC of a payment; returns its descriptor (JSON).
  Future<String> fund(FundRequest request);

  /// One look at an HTLC the wallet funded.
  Future<OutgoingReply> checkOutgoing(HtlcInfo htlc);

  /// Take back an expired HTLC the wallet funded.
  Future<void> refundOutgoing(HtlcInfo htlc);
}

extension AddHtlcWallet on CassisPlugin {
  /// Pay and be paid on `network` through `wallet`.
  Future<void> addHtlcWallet(String network, HtlcWallet wallet,
          {BigInt? incomingDeltaSecs}) =>
      addWallet(
        network: network,
        incomingDeltaSecs: incomingDeltaSecs,
        receiveTarget: (hash, amount, expiry) =>
            _text(() => wallet.receiveTarget(hash, amount, expiry)),
        cancelReceive: (hash) => _done(() => wallet.cancelReceive(hash)),
        verifyIncoming: (htlc) => _done(() => wallet.verifyIncoming(htlc)),
        claimIncoming: (htlc, preimage) =>
            _done(() => wallet.claimIncoming(htlc, preimage)),
        fund: (request) => _text(() => wallet.fund(request)),
        checkOutgoing: (htlc) async {
          try {
            return await wallet.checkOutgoing(htlc);
          } catch (e) {
            return OutgoingReply.err(_hookError(e));
          }
        },
        refundOutgoing: (htlc) => _done(() => wallet.refundOutgoing(htlc)),
      );
}

HookError _hookError(Object error) =>
    error is HookException ? error.error : HookError.failed(error.toString());

Future<TextReply> _text(Future<String> Function() hook) async {
  try {
    return TextReply.ok(await hook());
  } catch (e) {
    return TextReply.err(_hookError(e));
  }
}

Future<DoneReply> _done(Future<void> Function() hook) async {
  try {
    await hook();
    return const DoneReply.ok();
  } catch (e) {
    return DoneReply.err(_hookError(e));
  }
}
