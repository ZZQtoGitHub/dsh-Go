// Live test for the fork's SOCKS5 parameters crossing the isolate boundary.
// Opt-in, needs a local SOCKS5 proxy requiring user "u" / password "p".

import 'dart:io';

import 'package:dsh_app/remote/link_status.dart';
import 'package:dsh_app/remote/ssh/isolated_ssh_transport.dart';
import 'package:dsh_app/remote/ssh/ssh_host_config.dart';
import 'package:dsh_app/remote/ssh/ssh_transport.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  final env = Platform.environment;
  final enabled = env['DSH_APP_LIVE_SSH'] == '1';
  final skip = enabled ? false : 'set DSH_APP_LIVE_SSH=1';

  SshConnectParams paramsFor(String password) {
    final config = SshHostConfig(
      id: 'ssh-socks-live',
      name: '通过 SOCKS5',
      host: '127.0.0.1',
      port: int.parse(env['DSH_APP_LIVE_SSH_PORT'] ?? '22422'),
      user: env['DSH_APP_LIVE_SSH_USER'] ?? 'root',
      auth: SshAuthMethod.privateKey,
      socks5: Socks5Settings(host: '127.0.0.1', port: 10808, username: 'u'),
    );
    final secrets = SshSecrets(
      privateKey: File(env['DSH_APP_LIVE_SSH_KEY']!).readAsStringSync(),
      socks5Password: password,
    );
    return SshConnectParams.of(config, secrets);
  }

  test(
    'connects, pings and runs through an authenticated SOCKS5 proxy in the worker isolate',
    () async {
      final transport = await IsolatedSshTransport.connect(paramsFor('p'), (_) => true);
      addTearDown(transport.close);
      await transport.ping();
      final run = await transport.run('printf "via-socks5-ok"');
      expect(run.exitCode, 0);
      expect(run.stdout, 'via-socks5-ok');
    },
    timeout: const Timeout(Duration(seconds: 60)),
    skip: skip,
  );

  test(
    'a wrong proxy password is reported as HostLinkError across the isolate',
    () async {
      Object? failure;
      try {
        await IsolatedSshTransport.connect(paramsFor('wrong'), (_) => true);
      } catch (error) {
        failure = error;
      }
      expect(failure, isA<HostLinkError>());
    },
    timeout: const Timeout(Duration(seconds: 60)),
    skip: skip,
  );
}
