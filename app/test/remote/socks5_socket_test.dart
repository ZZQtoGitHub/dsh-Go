// SOCKS5 tunnel: the greeting/auth/CONNECT bytes we put on the wire must match
// RFC 1928/1929, and a proxy rejection must surface as a typed failure the
// transport can map to a localized error. Uses a local fake proxy so no real
// network or SSH server is involved.

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:dsh_app/remote/ssh/socks5_socket.dart';
import 'package:flutter_test/flutter_test.dart';

/// A scripted SOCKS5 proxy. Each step replies to one client message with a
/// fixed byte sequence; [received] records the exact bytes the client sent.
class _FakeProxy {
  _FakeProxy(this._replies);

  final List<List<int>> _replies;
  final List<Uint8List> received = [];
  late final ServerSocket listener;
  late final Future<void> done;

  static Future<_FakeProxy> start(List<List<int>> replies) async {
    final proxy = _FakeProxy(replies);
    proxy.listener = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    var step = 0;
    proxy.done = proxy.listener.listen((peer) {
      unawaited(() async {
        await for (final chunk in peer.cast<Uint8List>()) {
          proxy.received.add(chunk);
          if (step < proxy._replies.length) {
            peer.add(Uint8List.fromList(proxy._replies[step++]));
            await peer.flush();
          }
        }
      }());
    }).asFuture<void>();
    return proxy;
  }

  int get port => listener.port;

  Future<void> close() async {
    await listener.close();
  }
}

Uint8List _flatten(List<Uint8List> chunks) {
  final b = BytesBuilder(copy: false);
  for (final c in chunks) {
    b.add(c);
  }
  return b.takeBytes();
}

void main() {
  group('Socks5Socket.connect', () {
    test('no-auth handshake and CONNECT by domain name', () async {
      // greeting reply (no auth), then CONNECT reply: IPv4 bound addr 0.0.0.0:0
      final proxy = await _FakeProxy.start([
        [0x05, 0x00],
        [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0],
      ]);
      addTearDown(proxy.close);

      final socket = await Socks5Socket.connect(
        'example.com',
        2222,
        proxy: Socks5Config(host: '127.0.0.1', port: proxy.port),
        timeout: const Duration(seconds: 3),
      );
      addTearDown(socket.destroy);

      // Wait until both messages are recorded.
      await Future<void>.delayed(const Duration(milliseconds: 50));
      final sent = _flatten(proxy.received);
      // [05 01 00] greeting; [05 01 00 03 0b "example.com" 08 ae] CONNECT.
      expect(sent.sublist(0, 3), [0x05, 0x01, 0x00]);
      expect(sent[3], 0x05);
      expect(sent[4], 0x01);
      expect(sent[5], 0x00);
      expect(sent[6], 0x03); // ATYP domain
      final nameLen = sent[7];
      expect(nameLen, 11);
      expect(utf8.decode(sent.sublist(8, 8 + nameLen)), 'example.com');
      expect(sent.sublist(8 + nameLen, 10 + nameLen), [0x08, 0xae]); // port 2222
    });

    test('user/password subnegotiation is offered and performed', () async {
      final proxy = await _FakeProxy.start([
        [0x05, 0x02], // choose user/pass
        [0x01, 0x00], // auth ok
        [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0],
      ]);
      addTearDown(proxy.close);

      final socket = await Socks5Socket.connect(
        '10.0.0.5',
        22,
        proxy: Socks5Config(host: '127.0.0.1', port: proxy.port, username: 'alice', password: 'secret'),
        timeout: const Duration(seconds: 3),
      );
      addTearDown(socket.destroy);

      await Future<void>.delayed(const Duration(milliseconds: 50));
      final sent = _flatten(proxy.received);
      // Greeting offers both methods: [05 02 02 00].
      expect(sent.sublist(0, 4), [0x05, 0x02, 0x02, 0x00]);
      // Auth message: [01 05 "alice" 06 "secret"].
      expect(sent[4], 0x01);
      expect(sent[5], 5);
      expect(utf8.decode(sent.sublist(6, 11)), 'alice');
      expect(sent[11], 6);
      expect(utf8.decode(sent.sublist(12, 18)), 'secret');
      // CONNECT uses ATYP IPv4 for a literal address.
      expect(sent[18], 0x05);
      expect(sent[19], 0x01);
      expect(sent[20], 0x00);
      expect(sent[21], 0x01);
      expect(sent.sublist(22, 26), [10, 0, 0, 5]);
      expect(sent.sublist(26, 28), [0x00, 0x16]); // port 22
    });

    test('auth rejection throws authRejected', () async {
      final proxy = await _FakeProxy.start([
        [0x05, 0x02],
        [0x01, 0x01], // auth failed
      ]);
      addTearDown(proxy.close);

      expect(
        Socks5Socket.connect(
          'example.com',
          22,
          proxy: Socks5Config(host: '127.0.0.1', port: proxy.port, username: 'a', password: 'b'),
          timeout: const Duration(seconds: 3),
        ),
        throwsA(isA<Socks5Exception>().having((e) => e.socks5Failure, 'failure', Socks5Failure.authRejected)),
      );
    });

    test('no acceptable method throws noAuthMethod', () async {
      final proxy = await _FakeProxy.start([
        [0x05, 0xff], // no methods
      ]);
      addTearDown(proxy.close);

      expect(
        Socks5Socket.connect(
          'example.com',
          22,
          proxy: Socks5Config(host: '127.0.0.1', port: proxy.port),
          timeout: const Duration(seconds: 3),
        ),
        throwsA(isA<Socks5Exception>().having((e) => e.socks5Failure, 'failure', Socks5Failure.noAuthMethod)),
      );
    });

    test('CONNECT rejection throws connectRejected', () async {
      final proxy = await _FakeProxy.start([
        [0x05, 0x00],
        [0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0], // connection refused
      ]);
      addTearDown(proxy.close);

      expect(
        Socks5Socket.connect(
          'example.com',
          22,
          proxy: Socks5Config(host: '127.0.0.1', port: proxy.port),
          timeout: const Duration(seconds: 3),
        ),
        throwsA(isA<Socks5Exception>().having((e) => e.socks5Failure, 'failure', Socks5Failure.connectRejected)),
      );
    });
  });

  group('Socks5Config', () {
    test('hasCredentials reflects username only', () {
      expect(const Socks5Config(host: 'p', port: 1080).hasCredentials, isFalse);
      expect(const Socks5Config(host: 'p', port: 1080, username: 'u').hasCredentials, isTrue);
    });
  });
}
