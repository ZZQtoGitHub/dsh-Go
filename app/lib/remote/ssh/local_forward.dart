import 'dart:async';
import 'dart:io';

import 'ssh_transport.dart';

/// Opens a channel to the remote `dsh web` over whatever SSH connection is
/// current; may wait for a reconnect.
typedef TunnelOpener = Future<TunnelChannel> Function();

/// `127.0.0.1:<ephemeral>` on the phone, piped to the remote `dsh web`.
///
/// The listener outlives individual SSH connections: when SSH drops, open
/// sockets die (so DshClient's mux notices and retries), and new sockets wait
/// in [TunnelOpener] until the link has reconnected. The local port, and so
/// the DshClient's base URL, stays the same across reconnects.
class LocalForwarder {
  LocalForwarder._(this._server, this._open);

  final ServerSocket _server;
  final TunnelOpener _open;
  final Set<_Pair> _pairs = {};
  final Set<Socket> _pending = {};
  bool _closed = false;

  static Future<LocalForwarder> bind(TunnelOpener open) async {
    final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final forwarder = LocalForwarder._(server, open);
    server.listen(forwarder._accept, onError: (_) {});
    return forwarder;
  }

  int get port => _server.port;

  /// Number of live socket ↔ channel pairs.
  int get activeConnections => _pairs.length;

  Future<void> _accept(Socket socket) async {
    if (_closed) {
      socket.destroy();
      return;
    }
    try {
      socket.setOption(SocketOption.tcpNoDelay, true);
    } catch (_) {
      // Optional socket option.
    }
    _pending.add(socket);
    // Watch the socket while its channel is being opened: a client that gives
    // up during a reconnect must not leave a tunnel (or a pending slot) behind.
    // The subscription is handed to the pair afterwards — cancelling it would
    // close the socket — and anything sent before the channel exists is kept
    // and written first.
    final early = <List<int>>[];
    var attached = false;
    _Pair? pair;
    final watcher = socket.listen(
      (bytes) {
        if (!attached) {
          early.add(bytes);
          return;
        }
        pair!.forward(bytes);
      },
      onDone: () {
        if (!attached) {
          if (_pending.remove(socket)) socket.destroy();
        } else {
          pair!.remoteDone();
        }
      },
      onError: (_) {
        if (!attached) {
          if (_pending.remove(socket)) socket.destroy();
        } else {
          pair!.destroy();
        }
      },
      cancelOnError: true,
    );
    final TunnelChannel channel;
    try {
      channel = await _open();
    } catch (_) {
      _pending.remove(socket);
      unawaited(watcher.cancel());
      socket.destroy();
      return;
    }
    if (!_pending.remove(socket) || _closed) {
      unawaited(watcher.cancel());
      channel.destroy();
      socket.destroy();
      return;
    }
    pair = _Pair(socket, channel, watcher, early, onDone: (p) => _pairs.remove(p));
    attached = true;
    _pairs.add(pair);
    pair.start();
  }

  /// Cuts every open connection (SSH is gone; let clients notice now rather
  /// than at their next write).
  void dropConnections() {
    // Destroying a socket can synchronously run its watcher, which removes it
    // from _pending; iterate over a copy.
    for (final socket in [..._pending]) {
      socket.destroy();
    }
    _pending.clear();
    for (final pair in [..._pairs]) {
      pair.destroy();
    }
    _pairs.clear();
  }

  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    dropConnections();
    await _server.close();
  }
}

class _Pair {
  _Pair(this.socket, this.channel, this._up, this._early, {required this.onDone});

  final Socket socket;
  final TunnelChannel channel;
  final StreamSubscription<List<int>> _up;
  StreamSubscription<List<int>>? _down;

  /// Bytes the client sent before its channel existed; written first.
  final List<List<int>> _early;
  final void Function(_Pair) onDone;
  bool _done = false;
  bool _pumping = false;
  bool _endAfterPump = false;

  void start() {
    // A client reset can fail the write sink independently of the read
    // stream, before the channel is done and we flush the socket.
    unawaited(socket.done.then<void>((_) {}, onError: (Object _) => destroy()));
    _down = channel.stream.listen(
      socket.add,
      onDone: () async {
        try {
          await socket.flush();
        } catch (_) {}
        destroy();
      },
      onError: (Object _) => destroy(),
      cancelOnError: true,
    );
    unawaited(_pumpEarly());
  }

  Future<void> _pumpEarly() async {
    // Hold live delivery while replaying so bytes keep their order.
    _pumping = true;
    _up.pause();
    for (final bytes in _early) {
      try {
        await channel.write(bytes);
      } catch (_) {
        destroy();
        return;
      }
    }
    _early.clear();
    _pumping = false;
    if (_done) return;
    if (_endAfterPump) {
      remoteDone();
      return;
    }
    _up.resume();
  }

  /// A live chunk from the client: do not read the next one until the gateway
  /// has credit for this one.
  void forward(List<int> bytes) {
    _up.pause(channel.write(bytes).catchError((_) => destroy()));
  }

  void remoteDone() {
    if (_pumping) {
      _endAfterPump = true;
      return;
    }
    unawaited(channel.end().catchError((_) => destroy()));
  }

  void destroy() {
    if (_done) return;
    _done = true;
    unawaited(_up.cancel());
    unawaited(_down?.cancel());
    try {
      channel.destroy();
    } catch (_) {}
    socket.destroy();
    onDone(this);
  }
}
