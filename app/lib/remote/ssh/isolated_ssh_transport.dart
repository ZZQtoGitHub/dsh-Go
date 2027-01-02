// Runs one authenticated dartssh2 connection entirely in a background isolate.
//
// Socket reads, SSH packet parsing and the pure-Dart AES-GCM (pointycastle)
// AEAD decryption all execute on the worker isolate, so a multi-megabyte
// attachment arriving over a remote SSH tunnel can no longer monopolise the UI
// isolate's microtask queue (which froze input and caused ANR). The UI isolate
// keeps only a thin RPC proxy: ports carry requests, replies and the tunnelled
// byte streams.
//
// The worker reuses [DartSshTransport] unchanged; this file adds no crypto or
// protocol logic, only the isolate boundary.

import 'dart:async';
import 'dart:isolate';
import 'dart:typed_data';

import '../../l10n/l10n.dart';
import '../link_status.dart';
import 'remote_shell.dart';
import 'socks5_socket.dart';
import 'ssh_host_config.dart';
import 'ssh_transport.dart';

// ---- messages, main isolate -> worker isolate ----
const int _cmdConnect = 1;
const int _cmdCancel = 2;
const int _cmdClose = 3;
const int _cmdPing = 4;
const int _cmdOpenTunnel = 5;
const int _cmdTunnelWrite = 6;
const int _cmdTunnelEnd = 7;
const int _cmdTunnelDestroy = 8;
const int _cmdRun = 9;
const int _cmdRunBootstrap = 10;
const int _cmdExecOpen = 11;
const int _cmdExecWrite = 12;
const int _cmdExecEndStdin = 13;
const int _cmdExecClose = 14;
// Main isolate -> worker isolate: the local consumer paused or resumed a
// downstream byte stream. Pausing the worker's subscription makes the SSH
// socket stop being read once the in-flight chunks drain, so a slow consumer
// (file write, busy UI) no longer grows unbounded queues on either side.
const int _cmdFlow = 15;
// Main isolate -> worker isolate: read a file through the SFTP subsystem
// (an attach-only DSH can publish its launch token to a file).
const int _cmdReadTokenFile = 16;

/// Stream identifiers carried by [_cmdFlow].
const int _flowTunnel = 0;
const int _flowExecOut = 1;
const int _flowExecErr = 2;

// ---- messages, worker isolate -> main isolate ----
const int _evWorkerPort = 101;
const int _evVerifyHostKey = 102;
const int _evReply = 103;
const int _evClosed = 104;
const int _evTunnelData = 105;
const int _evTunnelDone = 106;
const int _evTunnelError = 107;
const int _evExecStdout = 108;
const int _evExecStderr = 109;
const int _evExecOutDone = 110;
const int _evExecErrDone = 111;
const int _evExecOutError = 112;
const int _evExecErrError = 113;
const int _evExecDone = 114;
const int _evExecDoneError = 115;

/// Same surface as [DartSshTransport], with every SSH operation executed in a
/// background isolate. The UI isolate only sends requests and relays bytes.
class IsolatedSshTransport implements SshTokenFileTransport, RemoteBootstrapShell, RemotePlatformShell, SshExecTransport {
  IsolatedSshTransport._(this._isolate, this._rx);

  final Isolate _isolate;
  final ReceivePort _rx;
  final Completer<SendPort> _workerPort = Completer<SendPort>();
  final Completer<void> _done = Completer<void>();
  final Map<int, Completer<Object?>> _pending = <int, Completer<Object?>>{};
  final Map<int, _IsolatedTunnelChannel> _tunnels = <int, _IsolatedTunnelChannel>{};
  final Map<int, _IsolatedExecChannel> _execs = <int, _IsolatedExecChannel>{};

  SendPort? _worker;
  HostKeyCheck? _verifyHostKey;
  Object? _hostKeyError;
  StackTrace? _hostKeyStack;
  int _nextId = 1;
  bool _closed = false;
  bool _workerClosed = false;
  bool _disposed = false;
  bool _connected = false;
  bool _windowsHost = false;

  /// Opens the SSH connection inside a fresh worker isolate. [params] and
  /// [verifyHostKey] keep their [DartSshTransport.connect] meaning; the host
  /// key check is relayed to this isolate and awaited by the worker.
  static Future<IsolatedSshTransport> connect(SshConnectParams params, HostKeyCheck verifyHostKey) async {
    final rx = ReceivePort();
    final Isolate isolate;
    try {
      isolate = await Isolate.spawn<_WorkerEntry>(
        _workerMain,
        rx.sendPort,
        debugName: 'ssh-transport',
        onError: rx.sendPort,
      );
    } catch (_) {
      rx.close();
      rethrow;
    }
    final transport = IsolatedSshTransport._(isolate, rx);
    transport._verifyHostKey = verifyHostKey;
    rx.listen(transport._onRaw);

    final SendPort worker;
    try {
      worker = await transport._workerPort.future.timeout(const Duration(seconds: 15));
    } on TimeoutException {
      transport._abort();
      throw TimeoutException('SSH worker did not start', const Duration(seconds: 15));
    }
    transport._worker = worker;

    final cancelled = params.cancelled;
    if (cancelled != null) {
      unawaited(
        cancelled.then<void>(
          (_) {
            if (transport._workerClosed || transport._disposed) return;
            if (transport._connected) {
              transport.close();
            } else {
              transport._send(<Object?>[_cmdCancel]);
            }
          },
          onError: (Object _) {
            if (transport._workerClosed || transport._disposed) return;
            if (transport._connected) transport.close();
          },
        ),
      );
    }

    try {
      final result = await transport._request(<Object?>[
        _cmdConnect,
        <String, Object?>{
          'host': params.host,
          'port': params.port,
          'username': params.username,
          'auth': params.auth.index,
          'password': params.secrets.password,
          'privateKey': params.secrets.privateKey,
          'passphrase': params.secrets.passphrase,
          'compression': params.compression,
          'timeoutMs': params.connectTimeout.inMilliseconds,
          'lang': AppLocale.current.languageCode,
          'proxy': params.proxy == null
              ? null
              : <String, Object?>{
                  'host': params.proxy!.host,
                  'port': params.proxy!.port,
                  'username': params.proxy!.username,
                  'password': params.proxy!.password,
                },
          'socks5Password': params.secrets.socks5Password,
        },
      ]);
      transport._windowsHost = (result as Map)['windowsHost'] == true;
      transport._connected = true;
      return transport;
    } catch (_) {
      final verdict = transport._hostKeyError;
      final verdictStack = transport._hostKeyStack;
      transport._abort();
      if (verdict != null) Error.throwWithStackTrace(verdict, verdictStack ?? StackTrace.current);
      rethrow;
    }
  }

  void _onRaw(Object? raw) {
    if (raw is! List || raw.isEmpty) return;
    final first = raw[0];
    if (first is int) {
      _dispatch(first, raw);
      return;
    }
    if (raw.length == 2 && first is String) {
      _onWorkerCrash(first);
    }
  }

  /// Handles worker events synchronously on the main isolate. Byte-pump events
  /// (data, done, errors) run once per chunk, so they must not bounce through
  /// an async function and allocate a Future each; only the host-key verdict
  /// is genuinely asynchronous.
  void _dispatch(int kind, List raw) {
    switch (kind) {
      case _evWorkerPort:
        if (!_workerPort.isCompleted) _workerPort.complete(raw[1] as SendPort);
        return;
      case _evVerifyHostKey:
        unawaited(_verifyHostKeyEvent(raw[1] as SendPort, PresentedHostKey(raw[2] as String, raw[3] as String)));
        return;
      case _evReply:
        final completer = _pending.remove(raw[1] as int);
        if (completer != null && !completer.isCompleted) {
          if (raw[2] == true) {
            completer.complete(raw.length > 3 ? raw[3] : null);
          } else {
            completer.completeError(_unpackFailure(raw[3]), StackTrace.empty);
          }
        }
        _maybeDispose();
        return;
      case _evClosed:
        _onTransportClosed();
        return;
      case _evTunnelData:
        _tunnels[raw[1] as int]?._data(_asBytes(raw[2]));
        return;
      case _evTunnelDone:
        _tunnels[raw[1] as int]?._done();
        return;
      case _evTunnelError:
        _tunnels[raw[1] as int]?._error(_unpackFailure(raw[2]));
        return;
      case _evExecStdout:
        _execs[raw[1] as int]?._stdout(_asBytes(raw[2]));
        return;
      case _evExecStderr:
        _execs[raw[1] as int]?._stderr(_asBytes(raw[2]));
        return;
      case _evExecOutDone:
        _execs[raw[1] as int]?._outDone();
        return;
      case _evExecErrDone:
        _execs[raw[1] as int]?._errDone();
        return;
      case _evExecOutError:
        _execs[raw[1] as int]?._outError(_unpackFailure(raw[2]));
        return;
      case _evExecErrError:
        _execs[raw[1] as int]?._errError(_unpackFailure(raw[2]));
        return;
      case _evExecDone:
        _execs[raw[1] as int]?._finish(raw[2] as int?, raw[3] as String?);
        return;
      case _evExecDoneError:
        _execs[raw[1] as int]?._finishError(_unpackFailure(raw[2]));
        return;
    }
  }

  Future<void> _verifyHostKeyEvent(SendPort reply, PresentedHostKey key) async {
    var ok = false;
    try {
      ok = await _verifyHostKey!(key);
    } catch (e, st) {
      _hostKeyError = e;
      _hostKeyStack = st;
      ok = false;
    }
    reply.send(ok);
  }

  void _onTransportClosed() {
    if (_workerClosed) return;
    _workerClosed = true;
    if (!_done.isCompleted) _done.complete();
    for (final tunnel in _tunnels.values.toList()) {
      tunnel._closeFromTransport();
    }
    for (final exec in _execs.values.toList()) {
      exec._closeFromTransport();
    }
    if (_pending.isNotEmpty) {
      // In-flight requests usually finish with their own error right after the
      // link dies (e.g. execute() timing out closes the client first). Give
      // those replies time to arrive, then release anything still waiting.
      Timer(const Duration(seconds: 10), () {
        if (_disposed) return;
        final failure = StateError('SSH transport closed');
        for (final completer in [..._pending.values]) {
          if (!completer.isCompleted) completer.completeError(failure, StackTrace.empty);
        }
        _pending.clear();
        _maybeDispose();
      });
    }
    _maybeDispose();
  }

  void _onWorkerCrash(String message) {
    if (_workerClosed) return;
    _workerClosed = true;
    final failure = StateError('SSH transport worker stopped: $message');
    for (final completer in [..._pending.values]) {
      if (!completer.isCompleted) completer.completeError(failure, StackTrace.empty);
    }
    _pending.clear();
    if (!_done.isCompleted) _done.complete();
    for (final tunnel in _tunnels.values.toList()) {
      tunnel._closeFromTransport();
    }
    for (final exec in _execs.values.toList()) {
      exec._closeFromTransport();
    }
    _maybeDispose();
  }

  void _abort() {
    _closed = true;
    _workerClosed = true;
    if (!_done.isCompleted) _done.complete();
    for (final tunnel in _tunnels.values.toList()) {
      tunnel._closeFromTransport();
    }
    for (final exec in _execs.values.toList()) {
      exec._closeFromTransport();
    }
    // Callers still awaiting a reply must not hang forever: the worker is
    // about to be killed and no reply can arrive any more.
    final failure = StateError('SSH transport closed');
    for (final completer in [..._pending.values]) {
      if (!completer.isCompleted) completer.completeError(failure, StackTrace.empty);
    }
    _pending.clear();
    _maybeDispose();
  }

  void _maybeDispose() {
    if (_disposed || !_workerClosed || _pending.isNotEmpty) return;
    _disposed = true;
    try {
      _rx.close();
    } catch (_) {}
    try {
      _isolate.kill(priority: Isolate.immediate);
    } catch (_) {}
  }

  void _send(List<Object?> message) {
    final worker = _worker;
    if (worker == null || _disposed) return;
    worker.send(message);
  }

  /// Relays a listener pause/resume to the worker. Fire-and-forget: the
  /// consumer's own stream already stopped delivering, and at most a handful
  /// of already-sent chunks can still arrive before the worker pauses.
  void _setFlow(int kind, int id, bool paused) {
    if (_disposed || _workerClosed) return;
    _send(<Object?>[_cmdFlow, kind, id, paused]);
  }

  Future<Object?> _request(List<Object?> body, {Duration? timeout}) {
    final worker = _worker;
    if (worker == null || _disposed) return Future<Object?>.error(StateError('SSH transport is not available'));
    final id = _nextId++;
    final completer = Completer<Object?>();
    _pending[id] = completer;
    worker.send(<Object?>[body[0], id, ...body.sublist(1)]);
    Future<Object?> future = completer.future;
    if (timeout != null) {
      future = future.timeout(
        timeout,
        onTimeout: () {
          _pending.remove(id);
          throw TimeoutException('SSH request', timeout);
        },
      );
    }
    return future;
  }

  @override
  bool get windowsHost => _windowsHost;

  @override
  Future<TunnelChannel> openTunnel(String host, int port) async {
    final id = await _request(<Object?>[_cmdOpenTunnel, host, port]) as int;
    final channel = _IsolatedTunnelChannel(this, id);
    _tunnels[id] = channel;
    return channel;
  }

  @override
  Future<void> ping({Duration timeout = const Duration(seconds: 10)}) async {
    // The worker owns the liveness timeout (it sees the socket). Keep a small
    // grace here so a verdict reached at the last moment still crosses the
    // isolate port instead of being reported as a timeout on this side.
    await _request(<Object?>[_cmdPing, timeout.inMilliseconds], timeout: timeout + const Duration(seconds: 2));
  }

  @override
  Future<void> get done => _done.future;

  @override
  bool get isClosed => _closed || _workerClosed;

  @override
  void close() {
    if (_closed) return;
    _closed = true;
    _send(<Object?>[_cmdClose]);
  }

  @override
  Future<RemoteExecResult> run(String script, {Duration timeout = const Duration(seconds: 30)}) async {
    final result = (await _request(<Object?>[_cmdRun, script, timeout.inMilliseconds]) as List).cast<Object?>();
    return RemoteExecResult(result[0] as int?, result[1] as String, result[2] as String);
  }

  @override
  Future<RemoteExecResult> runBootstrap(String script, {required Duration timeout, bool login = true}) async {
    final result = (await _request(<Object?>[_cmdRunBootstrap, script, timeout.inMilliseconds, login]) as List)
        .cast<Object?>();
    return RemoteExecResult(result[0] as int?, result[1] as String, result[2] as String);
  }

  @override
  Future<String> readTokenFile(String path) async =>
      await _request(<Object?>[_cmdReadTokenFile, path], timeout: const Duration(seconds: 30)) as String;

  @override
  Future<SshExecChannel> execute(String command, {Duration timeout = const Duration(seconds: 30)}) async {
    final id = await _request(<Object?>[_cmdExecOpen, command, timeout.inMilliseconds]) as int;
    final channel = _IsolatedExecChannel(this, id);
    _execs[id] = channel;
    return channel;
  }
}

Uint8List _asBytes(Object? value) {
  if (value is Uint8List) return value;
  return Uint8List.fromList((value as List).cast<int>());
}

Object? _packFailure(Object error) {
  if (error is HostLinkError) {
    return <String, Object?>{
      't': 'hostLink',
      'kind': error.kind.index,
      'message': error.message,
      'detail': error.detail,
      'retryable': error.retryable,
      'diag': error.diagnosticCode?.index,
    };
  }
  if (error is TunnelRefused) return <String, Object?>{'t': 'tunnelRefused', 'cause': error.cause?.toString()};
  if (error is SshExecClosed) return <String, Object?>{'t': 'execClosed'};
  if (error is TimeoutException) {
    return <String, Object?>{
      't': 'timeout',
      'message': error.message?.toString(),
      'ms': error.duration?.inMilliseconds,
    };
  }
  return <String, Object?>{'t': 'other', 'type': '${error.runtimeType}', 'message': '$error'};
}

Object _unpackFailure(Object? packed) {
  if (packed is Map) {
    switch (packed['t']) {
      case 'hostLink':
        final diag = packed['diag'] as int?;
        return HostLinkError(
          HostLinkErrorKind.values[packed['kind'] as int],
          packed['message'] as String,
          detail: packed['detail'] as String?,
          retryable: packed['retryable'] == true,
          diagnosticCode: diag == null ? null : HostLinkDiagnosticCode.values[diag],
        );
      case 'tunnelRefused':
        return TunnelRefused(packed['cause']);
      case 'execClosed':
        return const SshExecClosed();
      case 'timeout':
        final ms = packed['ms'] as int?;
        return TimeoutException(packed['message']?.toString(), ms == null ? null : Duration(milliseconds: ms));
      case 'other':
        return _RemoteSshFailure('${packed['type']}: ${packed['message']}');
    }
  }
  return _RemoteSshFailure('$packed');
}

class _RemoteSshFailure implements Exception {
  const _RemoteSshFailure(this.message);

  final String message;

  @override
  String toString() => message;
}

class _IsolatedTunnelChannel implements TunnelChannel {
  _IsolatedTunnelChannel(this._owner, this._id);

  final IsolatedSshTransport _owner;
  final int _id;
  // Pausing the listener pauses the worker's SSH channel subscription, so a
  // slow consumer (e.g. a backed-up local socket) applies TCP backpressure to
  // the remote side instead of buffering the whole download in memory.
  late final StreamController<Uint8List> _incoming = StreamController<Uint8List>(
    onPause: () => _owner._setFlow(_flowTunnel, _id, true),
    onResume: () => _owner._setFlow(_flowTunnel, _id, false),
  );
  bool _destroyed = false;

  @override
  Stream<Uint8List> get stream => _incoming.stream;

  @override
  Future<void> write(List<int> bytes) async {
    if (_destroyed) throw StateError('SSH tunnel closed');
    await _owner._request(<Object?>[_cmdTunnelWrite, _id, bytes is Uint8List ? bytes : Uint8List.fromList(bytes)]);
  }

  @override
  Future<void> end() async {
    if (_destroyed) return;
    await _owner._request(<Object?>[_cmdTunnelEnd, _id]);
  }

  @override
  void destroy() {
    if (_destroyed) return;
    _destroyed = true;
    _owner._tunnels.remove(_id);
    if (!_incoming.isClosed) unawaited(_incoming.close());
    _owner._send(<Object?>[_cmdTunnelDestroy, _id]);
  }

  void _data(Uint8List data) {
    if (!_incoming.isClosed) _incoming.add(data);
  }

  void _done() {
    if (!_incoming.isClosed) unawaited(_incoming.close());
    _owner._tunnels.remove(_id);
  }

  void _error(Object error) {
    if (!_incoming.isClosed) {
      _incoming.addError(error);
      unawaited(_incoming.close());
    }
    _owner._tunnels.remove(_id);
  }

  void _closeFromTransport() {
    if (!_incoming.isClosed) unawaited(_incoming.close());
  }
}

class _IsolatedExecChannel implements SshExecChannel {
  _IsolatedExecChannel(this._owner, this._id);

  final IsolatedSshTransport _owner;
  final int _id;
  late final StreamController<Uint8List> _out = StreamController<Uint8List>(
    onPause: () => _owner._setFlow(_flowExecOut, _id, true),
    onResume: () => _owner._setFlow(_flowExecOut, _id, false),
  );
  late final StreamController<Uint8List> _err = StreamController<Uint8List>(
    onPause: () => _owner._setFlow(_flowExecErr, _id, true),
    onResume: () => _owner._setFlow(_flowExecErr, _id, false),
  );
  final Completer<void> _done = Completer<void>();
  int? _exitCode;
  String? _exitSignal;
  bool _closed = false;

  @override
  Stream<Uint8List> get stdout => _out.stream;

  @override
  Stream<Uint8List> get stderr => _err.stream;

  @override
  Future<void> get done => _done.future;

  @override
  int? get exitCode => _exitCode;

  @override
  String? get exitSignal => _exitSignal;

  @override
  Future<void> write(Uint8List data) async {
    await _owner._request(<Object?>[_cmdExecWrite, _id, data]);
  }

  @override
  Future<void> endStdin() async {
    await _owner._request(<Object?>[_cmdExecEndStdin, _id]);
  }

  @override
  Future<void> close() async {
    if (_closed) return done;
    _closed = true;
    await _owner._request(<Object?>[_cmdExecClose, _id]);
    await done;
  }

  void _stdout(Uint8List data) {
    if (!_out.isClosed) _out.add(data);
  }

  void _stderr(Uint8List data) {
    if (!_err.isClosed) _err.add(data);
  }

  void _outDone() {
    if (!_out.isClosed) unawaited(_out.close());
  }

  void _errDone() {
    if (!_err.isClosed) unawaited(_err.close());
  }

  void _outError(Object error) {
    if (!_out.isClosed) {
      _out.addError(error);
      unawaited(_out.close());
    }
  }

  void _errError(Object error) {
    if (!_err.isClosed) {
      _err.addError(error);
      unawaited(_err.close());
    }
  }

  void _finish(int? exitCode, String? exitSignal) {
    _exitCode = exitCode;
    _exitSignal = exitSignal;
    _owner._execs.remove(_id);
    if (!_done.isCompleted) _done.complete();
  }

  void _finishError(Object error) {
    _owner._execs.remove(_id);
    if (!_done.isCompleted) _done.completeError(error);
  }

  void _closeFromTransport() {
    _owner._execs.remove(_id);
    if (!_out.isClosed) unawaited(_out.close());
    if (!_err.isClosed) unawaited(_err.close());
    if (!_done.isCompleted) _done.complete();
  }
}

// ---------------------------------------------------------------------------
// Background isolate
// ---------------------------------------------------------------------------

typedef _WorkerEntry = SendPort;

// Chunks up to this size are coalesced (for at most [_coalesceDelay]) before
// crossing the isolate boundary. SSH data packets are frequently small; one
// port message per packet wastes a serialization and a wakeup each time.
const int _coalesceBytes = 32 * 1024;
const Duration _coalesceDelay = Duration(milliseconds: 1);

/// Accumulates small byte chunks into fewer, larger isolate messages.
class _ChunkSender {
  _ChunkSender(this._send);

  final void Function(Uint8List data) _send;
  BytesBuilder? _builder;
  Timer? _timer;

  void add(Uint8List chunk) {
    if (chunk.isEmpty) return;
    if (_builder == null && chunk.length >= _coalesceBytes) {
      _send(chunk);
      return;
    }
    (_builder ??= BytesBuilder(copy: true)).add(chunk);
    if (_builder!.length >= _coalesceBytes) {
      flush();
    } else {
      _timer ??= Timer(_coalesceDelay, flush);
    }
  }

  /// Emits anything still buffered, preserving order before a done/error
  /// event that follows on the same stream.
  void flush() {
    _timer?.cancel();
    _timer = null;
    final builder = _builder;
    _builder = null;
    if (builder == null || builder.isEmpty) return;
    _send(builder.takeBytes());
  }

  void dispose() {
    _timer?.cancel();
    _timer = null;
    _builder = null;
  }
}

/// A worker-side subscription whose pause state is driven by the main
/// isolate through [_cmdFlow].
class _FlowControlledSub {
  _FlowControlledSub(this._subscription);

  final StreamSubscription _subscription;
  bool _paused = false;
  bool _canceled = false;

  void setPaused(bool paused) {
    if (_canceled || _paused == paused) return;
    _paused = paused;
    if (paused) {
      _subscription.pause();
    } else {
      _subscription.resume();
    }
  }

  void cancel() {
    if (_canceled) return;
    _canceled = true;
    unawaited(_subscription.cancel());
  }
}

class _WorkerStream {
  _WorkerStream(this.sub, this.sender);

  final _FlowControlledSub sub;
  final _ChunkSender sender;

  void flush() => sender.flush();

  void dispose() {
    sender.dispose();
    sub.cancel();
  }
}

@pragma('vm:entry-point')
void _workerMain(SendPort mainSend) {
  _SshWorker(mainSend).start();
}

void _applyLocale(String? languageCode) {
  final locale = switch (languageCode) {
    'zh' => AppLocale.zhCN,
    'en' => AppLocale.en,
    'ja' => AppLocale.ja,
    'ru' => AppLocale.ru,
    'es' => AppLocale.es,
    'ko' => AppLocale.ko,
    _ => AppLocale.zhCN,
  };
  AppLocale.use(locale);
}

class _SshWorker {
  _SshWorker(this._main);

  final SendPort _main;
  final ReceivePort _rx = ReceivePort();
  DartSshTransport? _transport;
  Completer<void>? _cancel;
  final Map<int, TunnelChannel> _tunnels = <int, TunnelChannel>{};
  final Map<int, SshExecChannel> _execs = <int, SshExecChannel>{};
  final Map<int, _WorkerStream> _tunnelStreams = <int, _WorkerStream>{};
  final Map<int, ({_WorkerStream out, _WorkerStream err})> _execStreams =
      <int, ({_WorkerStream out, _WorkerStream err})>{};
  int _nextChannel = 1;
  bool _closedSent = false;

  void start() {
    _rx.listen((Object? raw) {
      if (raw is! List || raw.isEmpty) return;
      final cmd = raw[0];
      if (cmd is int) _handleCommand(cmd, raw);
    });
    _main.send(<Object?>[_evWorkerPort, _rx.sendPort]);
  }

  void _handleCommand(int cmd, List raw) {
    switch (cmd) {
      case _cmdFlow:
        _applyFlow(raw[1] as int, raw[2] as int, raw[3] == true);
        return;
      case _cmdCancel:
        _cancelConnect();
        return;
      case _cmdClose:
        _transport?.close();
        return;
      case _cmdTunnelDestroy:
        _destroyTunnel(raw[1] as int);
        return;
      case _cmdConnect:
        unawaited(_connect(raw.cast<Object?>()));
        return;
      case _cmdPing:
        unawaited(_ping(raw.cast<Object?>()));
        return;
      case _cmdRun:
        unawaited(_run(raw.cast<Object?>(), bootstrap: false));
        return;
      case _cmdRunBootstrap:
        unawaited(_run(raw.cast<Object?>(), bootstrap: true));
        return;
      case _cmdReadTokenFile:
        unawaited(_readTokenFile(raw.cast<Object?>()));
        return;
      case _cmdOpenTunnel:
        unawaited(_openTunnel(raw.cast<Object?>()));
        return;
      case _cmdTunnelWrite:
        unawaited(_tunnelWrite(raw.cast<Object?>()));
        return;
      case _cmdTunnelEnd:
        unawaited(_tunnelEnd(raw.cast<Object?>()));
        return;
      case _cmdExecOpen:
        unawaited(_execOpen(raw.cast<Object?>()));
        return;
      case _cmdExecWrite:
        unawaited(_execWrite(raw.cast<Object?>()));
        return;
      case _cmdExecEndStdin:
        unawaited(_execEndStdin(raw.cast<Object?>()));
        return;
      case _cmdExecClose:
        unawaited(_execClose(raw.cast<Object?>()));
        return;
    }
  }

  void _applyFlow(int kind, int id, bool paused) {
    final _FlowControlledSub? sub = switch (kind) {
      _flowTunnel => _tunnelStreams[id]?.sub,
      _flowExecOut => _execStreams[id]?.out.sub,
      _flowExecErr => _execStreams[id]?.err.sub,
      _ => null,
    };
    sub?.setPaused(paused);
  }

  void _destroyTunnel(int id) {
    _tunnels.remove(id)?.destroy();
    _tunnelStreams.remove(id)?.dispose();
  }

  void _reply(int id, Object? data) => _main.send(<Object?>[_evReply, id, true, data]);

  void _replyError(int id, Object error) => _main.send(<Object?>[_evReply, id, false, _packFailure(error)]);

  DartSshTransport _need() {
    final transport = _transport;
    if (transport == null) throw StateError('SSH transport is not connected');
    return transport;
  }

  Future<bool> _verifyHostKey(PresentedHostKey key) async {
    final reply = ReceivePort();
    try {
      _main.send(<Object?>[_evVerifyHostKey, reply.sendPort, key.type, key.fingerprint]);
      final answer = await reply.first;
      return answer == true;
    } finally {
      reply.close();
    }
  }

  Future<void> _connect(List<Object?> msg) async {
    final reqId = msg[1] as int;
    final p = (msg[2] as Map).cast<String, Object?>();
    final cancel = Completer<void>();
    _cancel = cancel;
    try {
      _applyLocale(p['lang'] as String?);
      final rawProxy = p['proxy'];
      final socks5Password = p['socks5Password'] as String?;
      final params = SshConnectParams(
        host: p['host'] as String,
        port: p['port'] as int,
        username: p['username'] as String,
        auth: SshAuthMethod.values[p['auth'] as int],
        secrets: SshSecrets(
          password: p['password'] as String?,
          privateKey: p['privateKey'] as String?,
          passphrase: p['passphrase'] as String?,
          socks5Password: socks5Password,
        ),
        compression: p['compression'] as bool,
        connectTimeout: Duration(milliseconds: p['timeoutMs'] as int),
        cancelled: cancel.future,
        proxy: rawProxy is Map
            ? Socks5Config(
                host: rawProxy['host'] as String,
                port: rawProxy['port'] as int,
                username: (rawProxy['username'] as String?) ?? '',
                password: (rawProxy['password'] as String?) ?? socks5Password,
              )
            : null,
      );
      final transport = await DartSshTransport.connect(params, _verifyHostKey) as DartSshTransport;
      _transport = transport;
      _reply(reqId, <String, Object?>{'windowsHost': transport.windowsHost});
      unawaited(transport.done.then((_) => _transportEnded()));
    } catch (error) {
      _replyError(reqId, error);
    }
  }

  void _cancelConnect() {
    final transport = _transport;
    if (transport != null) {
      transport.close();
      return;
    }
    final cancel = _cancel;
    if (cancel != null && !cancel.isCompleted) cancel.complete();
  }

  void _transportEnded() {
    if (_closedSent) return;
    _closedSent = true;
    _main.send(<Object?>[_evClosed]);
    // Stay alive briefly so replies to in-flight commands (for example the
    // TimeoutException execute() raises after it closed the link) still reach
    // the host; the host kills this isolate once nothing is outstanding.
    Timer(const Duration(seconds: 5), () {
      try {
        _rx.close();
      } catch (_) {}
    });
  }

  Future<void> _ping(List<Object?> msg) async {
    final reqId = msg[1] as int;
    try {
      await _need().ping(timeout: Duration(milliseconds: msg[2] as int));
      _reply(reqId, null);
    } catch (error) {
      _replyError(reqId, error);
    }
  }

  Future<void> _run(List<Object?> msg, {required bool bootstrap}) async {
    final reqId = msg[1] as int;
    final script = msg[2] as String;
    final timeout = Duration(milliseconds: msg[3] as int);
    try {
      final transport = _need();
      final result = bootstrap
          ? await transport.runBootstrap(
              script,
              timeout: timeout,
              login: msg.length <= 4 || msg[4] != false,
            )
          : await transport.run(script, timeout: timeout);
      _reply(reqId, <Object?>[result.exitCode, result.stdout, result.stderr]);
    } catch (error) {
      _replyError(reqId, error);
    }
  }

  Future<void> _readTokenFile(List<Object?> msg) async {
    final reqId = msg[1] as int;
    try {
      final line = await _need().readTokenFile(msg[2] as String);
      _reply(reqId, line);
    } catch (error) {
      _replyError(reqId, error);
    }
  }

  Future<void> _openTunnel(List<Object?> msg) async {
    final reqId = msg[1] as int;
    final host = msg[2] as String;
    final port = msg[3] as int;
    try {
      // Backstop for callers that do not bound the open themselves: a
      // half-open connection must not leave the request pending forever.
      // A channel that arrives after the deadline is destroyed, not leaked.
      var abandoned = false;
      final channel = await _need()
          .openTunnel(host, port)
          .then((opened) {
            if (abandoned) {
              opened.destroy();
              throw TimeoutException('SSH tunnel open', const Duration(seconds: 30));
            }
            return opened;
          })
          .timeout(const Duration(seconds: 30), onTimeout: () {
            abandoned = true;
            throw TimeoutException('SSH tunnel open', const Duration(seconds: 30));
          });
      final id = _nextChannel++;
      _tunnels[id] = channel;
      final sender = _ChunkSender((data) {
        _main.send(<Object?>[_evTunnelData, id, data]);
      });
      var ended = false;
      void finish() {
        if (ended) return;
        ended = true;
        _tunnels.remove(id);
        _tunnelStreams.remove(id);
        sender.dispose();
        _main.send(<Object?>[_evTunnelDone, id]);
      }

      final sub = channel.stream.listen(
        sender.add,
        onError: (Object error, StackTrace stack) {
          if (ended) return;
          sender.flush();
          _main.send(<Object?>[_evTunnelError, id, _packFailure(error)]);
          finish();
        },
        onDone: () {
          if (ended) return;
          sender.flush();
          finish();
        },
        cancelOnError: true,
      );
      _tunnelStreams[id] = _WorkerStream(_FlowControlledSub(sub), sender);
      _reply(reqId, id);
    } catch (error) {
      _replyError(reqId, error);
    }
  }

  Future<void> _tunnelWrite(List<Object?> msg) async {
    final reqId = msg[1] as int;
    final id = msg[2] as int;
    final bytes = _asBytes(msg[3]);
    final channel = _tunnels[id];
    if (channel == null) {
      _replyError(reqId, StateError('SSH tunnel closed'));
      return;
    }
    try {
      await channel.write(bytes);
      _reply(reqId, null);
    } catch (error) {
      _replyError(reqId, error);
    }
  }

  Future<void> _tunnelEnd(List<Object?> msg) async {
    final reqId = msg[1] as int;
    final channel = _tunnels[msg[2] as int];
    if (channel == null) {
      _replyError(reqId, StateError('SSH tunnel closed'));
      return;
    }
    try {
      await channel.end();
      _reply(reqId, null);
    } catch (error) {
      _replyError(reqId, error);
    }
  }

  Future<void> _execOpen(List<Object?> msg) async {
    final reqId = msg[1] as int;
    final command = msg[2] as String;
    final timeout = Duration(milliseconds: msg[3] as int);
    try {
      final channel = await _need().execute(command, timeout: timeout);
      final id = _nextChannel++;
      _execs[id] = channel;
      final outSender = _ChunkSender((data) {
        _main.send(<Object?>[_evExecStdout, id, data]);
      });
      final errSender = _ChunkSender((data) {
        _main.send(<Object?>[_evExecStderr, id, data]);
      });
      final outSub = channel.stdout.listen(
        outSender.add,
        onDone: () {
          outSender.flush();
          _main.send(<Object?>[_evExecOutDone, id]);
        },
        onError: (Object error, StackTrace stack) {
          outSender.flush();
          _main.send(<Object?>[_evExecOutError, id, _packFailure(error)]);
        },
        cancelOnError: true,
      );
      final errSub = channel.stderr.listen(
        errSender.add,
        onDone: () {
          errSender.flush();
          _main.send(<Object?>[_evExecErrDone, id]);
        },
        onError: (Object error, StackTrace stack) {
          errSender.flush();
          _main.send(<Object?>[_evExecErrError, id, _packFailure(error)]);
        },
        cancelOnError: true,
      );
      _execStreams[id] = (
        out: _WorkerStream(_FlowControlledSub(outSub), outSender),
        err: _WorkerStream(_FlowControlledSub(errSub), errSender),
      );
      // A command that exits on its own (nobody calls close()) must not keep
      // its channel, subscriptions and coalescing buffers alive in the maps.
      void finishExec() {
        final streams = _execStreams.remove(id);
        if (streams != null) {
          streams.out.sender.flush();
          streams.err.sender.flush();
          streams.out.dispose();
          streams.err.dispose();
        }
        _execs.remove(id);
      }

      channel.done.then(
        (_) {
          outSender.flush();
          errSender.flush();
          _main.send(<Object?>[_evExecDone, id, channel.exitCode, channel.exitSignal]);
          finishExec();
        },
        onError: (Object error, StackTrace stack) {
          outSender.flush();
          errSender.flush();
          _main.send(<Object?>[_evExecDoneError, id, _packFailure(error)]);
          finishExec();
        },
      );
      _reply(reqId, id);
    } catch (error) {
      _replyError(reqId, error);
    }
  }

  Future<void> _execWrite(List<Object?> msg) async {
    final reqId = msg[1] as int;
    final channel = _execs[msg[2] as int];
    if (channel == null) {
      _replyError(reqId, const SshExecClosed());
      return;
    }
    try {
      await channel.write(_asBytes(msg[3]));
      _reply(reqId, null);
    } catch (error) {
      _replyError(reqId, error);
    }
  }

  Future<void> _execEndStdin(List<Object?> msg) async {
    final reqId = msg[1] as int;
    final channel = _execs[msg[2] as int];
    if (channel == null) {
      _replyError(reqId, const SshExecClosed());
      return;
    }
    try {
      await channel.endStdin();
      _reply(reqId, null);
    } catch (error) {
      _replyError(reqId, error);
    }
  }

  Future<void> _execClose(List<Object?> msg) async {
    final reqId = msg[1] as int;
    final id = msg[2] as int;
    final channel = _execs.remove(id);
    final streams = _execStreams.remove(id);
    if (streams != null) {
      streams.out.sender.flush();
      streams.err.sender.flush();
      streams.out.dispose();
      streams.err.dispose();
    }
    if (channel == null) {
      _reply(reqId, null);
      return;
    }
    try {
      await channel.close();
      _reply(reqId, null);
    } catch (error) {
      _replyError(reqId, error);
    }
  }
}
