// Opt-in live stress tests for the isolated SSH transport's byte pumps:
// chunk coalescing, pause/resume flow control and large-payload integrity.
//
//   DSH_APP_LIVE_SSH=1 DSH_APP_LIVE_SSH_PORT=22422 DSH_APP_LIVE_SSH_USER=root \
//   DSH_APP_LIVE_SSH_KEY=/tmp/dsh-isolated-ssh/id_ed25519 \
//   flutter test test/remote/isolated_ssh_transport_flow_live_test.dart

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:dsh_app/remote/ssh/isolated_ssh_transport.dart';
import 'package:dsh_app/remote/ssh/ssh_host_config.dart';
import 'package:dsh_app/remote/ssh/ssh_transport.dart';
import 'package:flutter_test/flutter_test.dart';

Uint8List _pattern(int length) {
  final bytes = Uint8List(length);
  var x = 0x12345678;
  for (var i = 0; i < length; i++) {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    bytes[i] = x & 0xff;
  }
  return bytes;
}

String _digest(List<int> bytes) => sha256.convert(bytes).toString();

void main() {
  final env = Platform.environment;
  final enabled = env['DSH_APP_LIVE_SSH'] == '1';
  final skip = enabled ? false : 'set DSH_APP_LIVE_SSH=1 (see file header)';

  late SshConnectParams params;

  setUpAll(() {
    if (!enabled) return;
    final config = SshHostConfig(
      id: 'ssh-live-flow',
      name: '本机 SSH',
      host: env['DSH_APP_LIVE_SSH_HOST'] ?? '127.0.0.1',
      port: int.parse(env['DSH_APP_LIVE_SSH_PORT'] ?? '22'),
      user: env['DSH_APP_LIVE_SSH_USER'] ?? env['USER']!,
      auth: SshAuthMethod.privateKey,
    );
    final secrets = SshSecrets(privateKey: File(env['DSH_APP_LIVE_SSH_KEY']!).readAsStringSync());
    params = SshConnectParams.of(config, secrets);
  });

  test(
    'tunnel download: 8 MiB with paused/resumed consumers stays byte-exact',
    () async {
      final transport = await IsolatedSshTransport.connect(params, (_) => true);
      addTearDown(transport.close);

      const total = 8 * 1024 * 1024;
      final payload = _pattern(total);
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(server.close);
      server.listen((socket) {
        socket.add(payload);
        socket.flush().then((_) => socket.close()).catchError((Object _) {});
      });

      final tunnel = await transport.openTunnel('127.0.0.1', server.port);
      final received = BytesBuilder(copy: false);
      final done = Completer<void>();
      var pauses = 0;
      late StreamSubscription<Uint8List> sub;
      sub = tunnel.stream.listen(
        (chunk) {
          received.add(chunk);
          if (pauses < 3 && received.length < total) {
            pauses++;
            sub.pause();
            Timer(const Duration(milliseconds: 50), sub.resume);
          }
        },
        onDone: done.complete,
        onError: (Object error, StackTrace stack) {
          if (!done.isCompleted) done.completeError(error, stack);
        },
      );
      await done.future.timeout(const Duration(seconds: 90));
      final bytes = received.takeBytes();
      expect(bytes.length, total);
      expect(_digest(bytes), _digest(payload));
      expect(pauses, 3);
    },
    timeout: const Timeout(Duration(seconds: 120)),
    skip: skip,
  );

  test(
    'exec stdout: 4 MiB plus many tiny chunks arrive intact across pauses',
    () async {
      final transport = await IsolatedSshTransport.connect(params, (_) => true);
      addTearDown(transport.close);

      // 4 MiB from one command, consumed with pauses.
      final big = await transport.execute('head -c 4194304 /dev/zero | tr "\\\\0" "A"', timeout: const Duration(seconds: 60));
      final collected = BytesBuilder(copy: false);
      final bigDone = Completer<void>();
      var pauses = 0;
      late StreamSubscription<Uint8List> sub;
      sub = big.stdout.listen(
        (chunk) {
          collected.add(chunk);
          if (pauses < 2 && collected.length < 4194304) {
            pauses++;
            sub.pause();
            Timer(const Duration(milliseconds: 50), sub.resume);
          }
        },
        onDone: bigDone.complete,
        onError: (Object error, StackTrace stack) {
          if (!bigDone.isCompleted) bigDone.completeError(error, stack);
        },
      );
      big.stderr.listen((_) {});
      await bigDone.future.timeout(const Duration(seconds: 90));
      await big.done.timeout(const Duration(seconds: 90));
      final bytes = collected.takeBytes();
      expect(bytes.length, 4194304);
      expect(bytes.every((b) => b == 0x41), isTrue);
      expect(big.exitCode, 0);
      await big.close();

      // Many small lines: exercises coalescing; compare with the run() path.
      const command = 'seq -w 1 100000';
      final expected = await transport.run(command, timeout: const Duration(seconds: 60));
      final lines = await transport.execute(command, timeout: const Duration(seconds: 60));
      final out = BytesBuilder(copy: false);
      final done = lines.stdout.listen(out.add).asFuture<void>();
      lines.stderr.listen((_) {});
      await done.timeout(const Duration(seconds: 60));
      await lines.done.timeout(const Duration(seconds: 60));
      expect(utf8.decode(out.takeBytes()), expected.stdout);
      await lines.close();
    },
    timeout: const Timeout(Duration(seconds: 150)),
    skip: skip,
  );

  test(
    'tunnel upload: 4 MiB written in 64 KiB writes reaches the peer intact',
    () async {
      final transport = await IsolatedSshTransport.connect(params, (_) => true);
      addTearDown(transport.close);

      const total = 4 * 1024 * 1024;
      final payload = _pattern(total);
      final received = BytesBuilder(copy: false);
      final sinkDone = Completer<void>();
      final sink = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(sink.close);
      sink.listen((socket) {
        socket.listen(
          received.add,
          onDone: () {
            socket.flush().then((_) => socket.close()).catchError((Object _) {});
            if (!sinkDone.isCompleted) sinkDone.complete();
          },
        );
      });

      final tunnel = await transport.openTunnel('127.0.0.1', sink.port);
      for (var offset = 0; offset < total; offset += 64 * 1024) {
        final end = math.min(offset + 64 * 1024, total);
        await tunnel.write(Uint8List.sublistView(payload, offset, end));
      }
      await tunnel.end();
      await sinkDone.future.timeout(const Duration(seconds: 90));
      final bytes = received.takeBytes();
      expect(bytes.length, total);
      expect(_digest(bytes), _digest(payload));
    },
    timeout: const Timeout(Duration(seconds: 120)),
    skip: skip,
  );

  test(
    'pausing the consumer stops the remote sender (flow control round-trip)',
    () async {
      final transport = await IsolatedSshTransport.connect(params, (_) => true);
      addTearDown(transport.close);

      const total = 32 * 1024 * 1024;
      final chunk = Uint8List(64 * 1024);
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(server.close);
      var written = 0;

      Future<void> pump(Socket socket) async {
        Stream<Uint8List> source() async* {
          while (written < total) {
            final n = math.min(chunk.length, total - written);
            written += n;
            yield Uint8List.sublistView(chunk, 0, n);
          }
        }

        await socket.addStream(source());
        await socket.flush();
        await socket.close();
      }

      server.listen((socket) {
        unawaited(pump(socket).catchError((Object _) {}));
      });

      final tunnel = await transport.openTunnel('127.0.0.1', server.port);
      var received = 0;
      final done = Completer<void>();
      late StreamSubscription<Uint8List> sub;
      int? writtenAtPause;
      int? writtenAtResume;
      sub = tunnel.stream.listen(
        (data) {
          received += data.length;
          if (writtenAtPause == null) {
            writtenAtPause = written;
            sub.pause();
            Timer(const Duration(seconds: 2), () {
              writtenAtResume = written;
              sub.resume();
            });
          }
        },
        onDone: done.complete,
        onError: (Object error, StackTrace stack) {
          if (!done.isCompleted) done.completeError(error, stack);
        },
      );
      await done.future.timeout(const Duration(seconds: 120));
      final duringPause = writtenAtResume! - writtenAtPause!;
      // ignore: avoid_print
      print('flow control: sent while consumer paused 2s = $duringPause bytes of $total');
      expect(received, total);
      // Without pause propagation the sender kept streaming at crypto speed
      // (~15.8 MiB in 2 s measured before the fix); with it, progress during
      // the pause is bounded by the SSH receive window plus socket buffers
      // (3.1-4.5 MiB measured).
      expect(duringPause, lessThan(total ~/ 4));
    },
    timeout: const Timeout(Duration(seconds: 150)),
    skip: skip,
  );
}
