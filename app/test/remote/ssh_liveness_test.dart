// Liveness helpers: inbound traffic counts as proof of life for a keepalive.

import 'dart:async';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dsh_app/remote/ssh/ssh_liveness.dart';
import 'package:flutter_test/flutter_test.dart';

class _FakeSocket implements SSHSocket {
  final incoming = StreamController<Uint8List>();
  final outgoing = StreamController<List<int>>();
  final closed = Completer<void>();
  int destroys = 0;
  int closes = 0;
  int flushes = 0;

  @override
  Stream<Uint8List> get stream => incoming.stream;
  @override
  StreamSink<List<int>> get sink => outgoing.sink;
  @override
  Future<void> get done => closed.future;
  @override
  Future<void> close() {
    closes++;
    if (!closed.isCompleted) closed.complete();
    return done;
  }

  @override
  void destroy() {
    destroys++;
    if (!closed.isCompleted) closed.complete();
  }

  @override
  Future<void> flush() async {
    flushes++;
  }
}

void main() {
  test('inbound chunks advance seq and emit each new value; empty chunks are ignored', () async {
    final raw = _FakeSocket();
    final socket = InboundActivitySocket(raw);
    final seen = <int>[];
    final sub = socket.inbound.listen(seen.add);
    final chunks = <Uint8List>[];
    final read = socket.stream.listen(chunks.add);

    raw.incoming.add(Uint8List.fromList([1, 2]));
    raw.incoming.add(Uint8List(0));
    raw.incoming.add(Uint8List.fromList([3]));
    await Future<void>.delayed(Duration.zero);

    expect(socket.seq, 2);
    expect(seen, [1, 2]);
    expect(chunks.map((c) => c.length).toList(), [2, 0, 1]);
    await sub.cancel();
    await read.cancel();
  });

  test('socket delegates sink, done, close, destroy and flush', () async {
    final raw = _FakeSocket();
    final socket = InboundActivitySocket(raw);
    final out = <int>[];
    final sub = raw.outgoing.stream.listen(out.addAll);
    socket.sink.add([9, 8]);
    await socket.flush();
    await socket.close();
    socket.destroy();
    await Future<void>.delayed(Duration.zero);

    expect(out, [9, 8]);
    expect(raw.flushes, 1);
    expect(raw.closes, 1);
    expect(raw.destroys, 1);
    await sub.cancel();
  });

  test('a ping completes when the reply arrives', () async {
    final reply = Completer<void>();
    final inbound = StreamController<int>.broadcast();
    final result = awaitPingReply(reply.future, seenSeq: 0, inbound: inbound.stream, timeout: const Duration(seconds: 1));
    reply.complete();
    await result;
    await inbound.close();
  });

  test('a ping completes on fresh inbound traffic even when the reply never arrives', () async {
    final reply = Completer<void>();
    final inbound = StreamController<int>.broadcast();
    final stopwatch = Stopwatch()..start();
    final result = awaitPingReply(
      reply.future,
      seenSeq: 3,
      inbound: inbound.stream,
      timeout: const Duration(seconds: 5),
    );
    inbound.add(4);
    await result;
    stopwatch.stop();
    expect(stopwatch.elapsed, lessThan(const Duration(seconds: 1)));
    await inbound.close();
  });

  test('a ping times out when neither the reply nor new traffic arrives', () async {
    final reply = Completer<void>();
    final inbound = StreamController<int>.broadcast();
    await expectLater(
      awaitPingReply(reply.future, seenSeq: 0, inbound: inbound.stream, timeout: const Duration(milliseconds: 20)),
      throwsA(isA<TimeoutException>()),
    );
    await inbound.close();
  });

  test('stale sequence numbers from before the ping do not count as liveness', () async {
    final reply = Completer<void>();
    final inbound = StreamController<int>.broadcast();
    final result = awaitPingReply(
      reply.future,
      seenSeq: 5,
      inbound: inbound.stream,
      timeout: const Duration(milliseconds: 30),
    );
    inbound.add(5);
    await expectLater(result, throwsA(isA<TimeoutException>()));
    await inbound.close();
  });

  test('a reply error surfaces as that error', () async {
    final reply = Completer<void>();
    final inbound = StreamController<int>.broadcast();
    final result = awaitPingReply(reply.future, seenSeq: 0, inbound: inbound.stream, timeout: const Duration(seconds: 1));
    reply.completeError(StateError('transport closed'));
    await expectLater(result, throwsA(isA<StateError>()));
    await inbound.close();
  });

  test('traffic that raced before the subscription is noticed via currentSeq', () async {
    final reply = Completer<void>();
    final inbound = StreamController<int>.broadcast();
    final result = awaitPingReply(
      reply.future,
      seenSeq: 2,
      inbound: inbound.stream,
      currentSeq: () => 3,
      timeout: const Duration(seconds: 1),
    );
    await result.timeout(const Duration(milliseconds: 100));
    await inbound.close();
  });

  test('a late reply error after inbound already settled the ping is not unhandled', () async {
    final reply = Completer<void>();
    final inbound = StreamController<int>.broadcast();
    final result = awaitPingReply(
      reply.future,
      seenSeq: 0,
      inbound: inbound.stream,
      timeout: const Duration(seconds: 1),
    );
    inbound.add(1);
    await result;
    reply.completeError(StateError('late failure'));
    await Future<void>.delayed(const Duration(milliseconds: 5));
    await inbound.close();
  });
}
