import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';

/// Static, non-secret description of the SOCKS5 proxy used to reach an SSH
/// host. The proxy password travels separately in [SshSecrets].
class Socks5Config {
  const Socks5Config({required this.host, required this.port, this.username = '', this.password});

  final String host;
  final int port;
  final String username;

  /// Never stored or logged; passed straight to the handshake.
  final String? password;

  bool get hasCredentials => username.isNotEmpty;
}

enum Socks5Failure {
  proxyUnreachable,
  proxyTimeout,
  authRejected,
  noAuthMethod,
  connectRejected,
  protocol,
}

/// A SOCKS5 negotiation failure. [socks5Failure] is a closed vocabulary so the
/// transport can map it to a localized, actionable error; [detail] is raw
/// technical context and is never shown as the headline.
class Socks5Exception implements Exception {
  const Socks5Exception(this.socks5Failure, {this.detail});

  final Socks5Failure socks5Failure;
  final Object? detail;

  @override
  String toString() => 'Socks5Exception: $socks5Failure${detail == null ? '' : ' ($detail)'}';

  String get debugLabel => socks5Failure.name;
}

/// An [SSHSocket] that reaches the SSH server through a SOCKS5 proxy.
///
/// The SOCKS5 handshake (RFC 1928 greeting + RFC 1929 user/pass subnegotiation
/// + CONNECT) consumes bytes from the same socket that then carries SSH. A
/// single [StreamIterator] holds the read side through both phases: bytes are
/// pulled exactly during the handshake, and any chunk read past the reply is
/// buffered and replayed to SSH before the stream's remaining events.
class Socks5Socket implements SSHSocket {
  Socks5Socket._(this._socket, this._reader, this._pending);

  final Socket _socket;
  final _StreamPuller _reader;

  /// Bytes read past the end of the handshake reply. Must be delivered before
  /// the iterator's remaining events.
  final Uint8List _pending;

  Stream<Uint8List>? _stream;

  /// Connects to [proxy] and tunnels to [host]:[port] through it.
  static Future<Socks5Socket> connect(
    String host,
    int port, {
    required Socks5Config proxy,
    Duration timeout = const Duration(seconds: 12),
  }) async {
    final Socket socket;
    try {
      socket = await Socket.connect(proxy.host, proxy.port, timeout: timeout);
    } on SocketException catch (e) {
      throw Socks5Exception(Socks5Failure.proxyUnreachable, detail: e);
    } on TimeoutException catch (e) {
      throw Socks5Exception(Socks5Failure.proxyTimeout, detail: e);
    }

    final reader = _StreamPuller(socket.cast<Uint8List>());
    try {
      await _negotiate(reader, socket, host, port, proxy, timeout);
    } catch (e) {
      socket.destroy();
      if (e is Socks5Exception) rethrow;
      throw Socks5Exception(Socks5Failure.protocol, detail: e);
    }
    return Socks5Socket._(socket, reader, reader.takePending());
  }

  static Future<void> _negotiate(
    _StreamPuller read,
    Socket socket,
    String host,
    int port,
    Socks5Config proxy,
    Duration timeout,
  ) async {
    // Greeting: offer user/pass when credentials exist, plus no-auth as a
    // fallback. A proxy that insists on auth when we offered none is reported
    // as such rather than silently downgraded.
    final methods = <int>[if (proxy.hasCredentials) 0x02, 0x00];
    socket.add(Uint8List.fromList([0x05, methods.length, ...methods]));
    await socket.flush();

    final choice = await read.exactly(2, timeout);
    if (choice[0] != 0x05) throw const Socks5Exception(Socks5Failure.protocol, detail: 'bad greeting version');
    final method = choice[1];
    if (method == 0xff) throw const Socks5Exception(Socks5Failure.noAuthMethod);
    if (method == 0x02) {
      if (!proxy.hasCredentials) {
        throw const Socks5Exception(Socks5Failure.noAuthMethod, detail: 'proxy requires credentials');
      }
      final user = utf8.encode(proxy.username);
      final pass = utf8.encode(proxy.password ?? '');
      if (user.length > 255 || pass.length > 255) {
        throw const Socks5Exception(Socks5Failure.protocol, detail: 'credentials too long');
      }
      socket.add(Uint8List.fromList([0x01, user.length, ...user, pass.length, ...pass]));
      await socket.flush();
      final auth = await read.exactly(2, timeout);
      if (auth[0] != 0x01) throw const Socks5Exception(Socks5Failure.protocol, detail: 'bad auth reply');
      if (auth[1] != 0x00) throw Socks5Exception(Socks5Failure.authRejected, detail: auth[1]);
    } else if (method != 0x00) {
      throw const Socks5Exception(Socks5Failure.protocol, detail: 'unknown auth method');
    }

    // CONNECT request: domain names are resolved by the proxy (needed for
    // hosts only reachable from the proxy's network); IP literals are sent as
    // their packed address.
    final address = _encodeAddress(host);
    socket.add(Uint8List.fromList([0x05, 0x01, 0x00, ...address, (port >> 8) & 0xff, port & 0xff]));
    await socket.flush();

    final reply = await read.exactly(4, timeout);
    if (reply[0] != 0x05) throw const Socks5Exception(Socks5Failure.protocol, detail: 'bad reply version');
    if (reply[1] != 0x00) {
      throw Socks5Exception(Socks5Failure.connectRejected, detail: reply[1]);
    }
    // Skip the bound address and port; their length depends on ATYP.
    final boundLength = switch (reply[3]) {
      0x01 => 4,
      0x04 => 16,
      0x03 => (await read.exactly(1, timeout))[0],
      _ => throw const Socks5Exception(Socks5Failure.protocol, detail: 'bad bound address type'),
    };
    await read.exactly(boundLength + 2, timeout);
  }

  static List<int> _encodeAddress(String host) {
    final ip = InternetAddress.tryParse(host);
    if (ip != null) {
      final raw = ip.rawAddress;
      if (raw.length == 4) return [0x01, ...raw];
      if (raw.length == 16) return [0x04, ...raw];
    }
    final name = utf8.encode(host);
    if (name.isEmpty || name.length > 255) {
      throw const Socks5Exception(Socks5Failure.protocol, detail: 'bad destination host');
    }
    return [0x03, name.length, ...name];
  }

  @override
  Stream<Uint8List> get stream => _stream ??= _buildStream();

  Stream<Uint8List> _buildStream() async* {
    if (_pending.isNotEmpty) yield _pending;
    yield* _reader.rest;
  }

  @override
  StreamSink<List<int>> get sink => _socket;

  @override
  Future<void> get done => _socket.done;

  @override
  Future<void> close() => _socket.close();

  @override
  void destroy() => _socket.destroy();

  @override
  Future<void> flush() => _socket.flush();
}

/// Pulls exact byte counts from a chunked stream during the handshake and
/// keeps the unconsumed tail of the last chunk for the SSH layer. Implemented
/// with [StreamIterator] from dart:async so no extra package is needed.
class _StreamPuller {
  _StreamPuller(this._source);

  final Stream<Uint8List> _source;
  late final StreamIterator<Uint8List> _it = StreamIterator<Uint8List>(_source);
  Uint8List _pending = Uint8List(0);

  Future<Uint8List> exactly(int count, Duration timeout) async {
    final out = BytesBuilder(copy: false);
    if (_pending.isNotEmpty) {
      if (_pending.length >= count) {
        out.add(Uint8List.sublistView(_pending, 0, count));
        _pending = Uint8List.sublistView(_pending, count);
        return out.takeBytes();
      }
      out.add(_pending);
      count -= _pending.length;
      _pending = Uint8List(0);
    }
    while (count > 0) {
      if (!await _it.moveNext().timeout(timeout)) {
        throw const SocketException('stream closed during SOCKS5 handshake');
      }
      final chunk = _it.current;
      if (chunk.isEmpty) continue;
      if (chunk.length > count) {
        out.add(Uint8List.sublistView(chunk, 0, count));
        _pending = Uint8List.sublistView(chunk, count);
        return out.takeBytes();
      }
      out.add(chunk);
      count -= chunk.length;
    }
    return out.takeBytes();
  }

  /// The events not yet pulled from the iterator, for SSH after the handshake.
  Stream<Uint8List> get rest async* {
    while (await _it.moveNext()) {
      yield _it.current;
    }
  }

  Uint8List takePending() {
    final value = _pending;
    _pending = Uint8List(0);
    return value;
  }
}
