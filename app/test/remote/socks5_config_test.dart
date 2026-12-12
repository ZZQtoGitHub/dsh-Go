// SOCKS5 config persistence: proxy settings are non-secret config fields that
// round-trip through JSON, participate in connection identity, and never leak
// the password. The password itself lives in SshSecrets under its own key.

import 'package:dsh_app/remote/ssh/ssh_host_config.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  SshHostConfig host({Socks5Settings? socks5}) => SshHostConfig(
        id: 'ssh-abc',
        name: 'server',
        host: 'example.com',
        user: 'root',
        socks5: socks5,
      );

  group('Socks5Settings', () {
    test('toJson/fromJson round-trip', () {
      const s = Socks5Settings(host: 'proxy.local', port: 1080, username: 'alice');
      expect(Socks5Settings.fromJson(s.toJson()), s);
    });

    test('trims host, defaults invalid port, keeps username', () {
      final s = Socks5Settings.fromJson({'host': '  proxy.local  ', 'port': -1, 'username': 'bob'});
      expect(s, isNotNull);
      expect(s!.host, 'proxy.local');
      expect(s.port, Socks5Settings.defaultPort);
      expect(s.username, 'bob');
    });

    test('rejects empty host and non-map input', () {
      expect(Socks5Settings.fromJson({'host': '  ', 'port': 1080}), isNull);
      expect(Socks5Settings.fromJson(null), isNull);
      expect(Socks5Settings.fromJson('proxy.local'), isNull);
    });
  });

  group('SshHostConfig socks5', () {
    test('round-trips with proxy, password stays out of JSON', () {
      final config = host(socks5: const Socks5Settings(host: 'proxy.local', port: 1080, username: 'alice'));
      final json = config.toJson();
      expect(json['socks5'], isA<Map>());
      expect(SshHostConfig.fromJson(json), config);
      expect(json.containsKey('socks5Password'), isFalse);
      expect(json.toString().contains('secret'), isFalse);
    });

    test('direct host has no socks5 key', () {
      final json = host().toJson();
      expect(json.containsKey('socks5'), isFalse);
      expect(SshHostConfig.fromJson(json)!.socks5, isNull);
    });

    test('proxy participates in connection identity', () {
      final direct = host();
      final proxied = host(socks5: const Socks5Settings(host: 'proxy.local'));
      final moved = host(socks5: const Socks5Settings(host: 'other.local'));
      expect(proxied.connectionKey, isNot(direct.connectionKey));
      expect(moved.connectionKey, isNot(proxied.connectionKey));
    });

    test('copyWith can set and clear the proxy', () {
      final proxied = host(socks5: const Socks5Settings(host: 'proxy.local'));
      expect(proxied.socks5, isNotNull);
      final cleared = proxied.copyWith(socks5: () => null);
      expect(cleared.socks5, isNull);
      expect(cleared.connectionKey, host().connectionKey);
    });

    test('equality and hashCode include the proxy', () {
      expect(host(socks5: const Socks5Settings(host: 'p')), isNot(host(socks5: const Socks5Settings(host: 'q'))));
      expect(host(socks5: const Socks5Settings(host: 'p')).hashCode,
          isNot(host(socks5: const Socks5Settings(host: 'q')).hashCode));
    });
  });

  group('SshSecrets socks5Password', () {
    test('uses an independent key that does not collide with SSH password', () {
      expect(SshSecrets.passwordKey('ssh-abc'), isNot(SshSecrets.socks5PasswordKey('ssh-abc')));
      const secrets = SshSecrets(password: 'ssh-pass', socks5Password: 'proxy-pass');
      expect(secrets.password, 'ssh-pass');
      expect(secrets.socks5Password, 'proxy-pass');
    });
  });
}
