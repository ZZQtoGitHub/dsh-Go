import 'dart:async';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';

/// Wraps an [SSHSocket] and counts inbound chunks.
///
/// A keepalive is a question ("are you there?") that can be delayed or lost
/// on a congested link even though the TCP connection is healthy. Bytes still
/// arriving from the server prove the same thing without waiting for a reply,
/// so the transport pairs this tracker with the ping in [awaitPingReply].
class InboundActivitySocket implements SSHSocket {
  InboundActivitySocket(this._inner);

  final SSHSocket _inner;
  final StreamController<int> _inbound = StreamController<int>.broadcast(sync: true);
  int _seq = 0;

  /// Monotonic count of non-empty chunks received from the server.
  int get seq => _seq;

  /// Emits each new [seq] as inbound chunks arrive.
  Stream<int> get inbound => _inbound.stream;

  late final Stream<Uint8List> _stream = _inner.stream.map((chunk) {
    if (chunk.isNotEmpty) {
      _seq++;
      if (_inbound.hasListener) _inbound.add(_seq);
    }
    return chunk;
  });

  @override
  Stream<Uint8List> get stream => _stream;

  @override
  StreamSink<List<int>> get sink => _inner.sink;

  @override
  Future<void> get done => _inner.done;

  @override
  Future<void> close() => _inner.close();

  @override
  void destroy() => _inner.destroy();

  @override
  Future<void> flush() => _inner.flush();
}

/// Waits for a keepalive [reply], but also accepts new inbound traffic after
/// [seenSeq] as proof of life.
///
/// The link is declared dead only when [timeout] passes with neither a reply
/// nor any byte received from the server. Errors from [reply] still propagate
/// so a closed transport is reported as closed.
///
/// [currentSeq] closes the small window between taking [seenSeq] and
/// subscribing to [inbound]: traffic that arrived in between is noticed by
/// the immediate check after subscribing.
Future<void> awaitPingReply(
  Future<void> reply, {
  required int seenSeq,
  Stream<int>? inbound,
  int Function()? currentSeq,
  required Duration timeout,
}) async {
  final settled = Completer<void>();
  void finish() {
    if (!settled.isCompleted) settled.complete();
  }

  void fail(Object error, StackTrace stack) {
    if (!settled.isCompleted) settled.completeError(error, stack);
  }

  // onError returns normally when the verdict is already settled, so a late
  // failure of an abandoned reply never escapes as an unhandled error.
  reply.then((_) => finish(), onError: fail);

  StreamSubscription<int>? subscription;
  if (inbound != null) {
    subscription = inbound.listen((seq) {
      if (seq > seenSeq) finish();
    });
    if (currentSeq != null && currentSeq() != seenSeq) finish();
  }

  try {
    await settled.future.timeout(timeout);
  } finally {
    await subscription?.cancel();
  }
}
