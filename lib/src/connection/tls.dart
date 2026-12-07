import 'dart:async';
import 'dart:collection';
import 'dart:io';
import 'dart:typed_data';

import 'package:charcode/ascii.dart';
import 'package:meta/meta.dart';

import '../../postgres.dart';
import 'keep_alive.dart';
import 'resolved_settings.dart';

/// Opens the connection that [connectTls] upgrades. Tests replace it to
/// inspect the socket, as `IOOverrides` only covers [Socket.connect].
@visibleForTesting
Future<RawSocket> Function(Object host, int port, {Duration? timeout})
connectRawSocket = RawSocket.connect;

/// Connects to [address] and upgrades the connection to TLS after an
/// SSLRequest, returning the decrypted bytes and a sink that encrypts them.
///
/// This works on a [RawSocket] instead of a [Socket]: [SecureSocket.secure]
/// takes over the [Socket], so destroying it does nothing once the handshake
/// has started. A handshake that stalls would then keep the socket open until
/// the server closes it. Here the [RawSocket] stays reachable and is closed
/// on any failure, including a timeout.
Future<(Stream<Uint8List>, StreamSink<List<int>>)> connectTls(
  Object address,
  int port,
  ResolvedConnectionSettings settings, {
  required bool isUnixSocket,
}) async {
  final socket = await connectRawSocket(
    address,
    port,
    timeout: settings.connectTimeout,
  );
  try {
    if (!isUnixSocket) {
      try {
        // Disable Nagle's algorithm before the SSL request and TLS handshake.
        socket.setOption(SocketOption.tcpNoDelay, true);
      } on UnsupportedError {
        // Some socket implementations do not support this option.
      }
      // Must happen before the TLS upgrade: RawSecureSocket has no
      // setRawOption.
      applyKeepAliveWith(socket.setRawOption, settings.keepAlive);
    }

    final answer = Completer<int>();
    // Handed over to RawSecureSocket.secure, which cancels it.
    // ignore: cancel_subscriptions
    final subscription = socket.listen(
      (event) {
        if (answer.isCompleted) {
          return;
        }
        switch (event) {
          case RawSocketEvent.read:
            final data = socket.read();
            if (data == null) {
              return;
            }
            if (data.length != 1) {
              answer.completeError(
                PgException(
                  'Could not initialize SSL connection, received unknown byte stream.',
                ),
              );
              return;
            }
            answer.complete(data.first);
          case RawSocketEvent.readClosed:
          case RawSocketEvent.closed:
            answer.completeError(
              PgException(
                'Could not initialize SSL connection, connection closed during handshake.',
              ),
            );
          case RawSocketEvent.write:
            break;
        }
      },
      onError: (Object e, StackTrace s) {
        if (!answer.isCompleted) {
          answer.completeError(e, s);
        }
      },
    );

    // Query if SSL is possible by sending a SSLRequest message
    final byteBuffer = ByteData(8);
    byteBuffer.setUint32(0, 8);
    byteBuffer.setUint32(4, 80877103);
    socket.write(byteBuffer.buffer.asUint8List());

    final byte = await answer.future.timeout(settings.connectTimeout);
    if (byte != $S) {
      // This server does not support SSL
      throw PgException(
        'Server does not support SSL, but it was required (default configuration). '
        'To disable secure connections, use `ConnectionSettings(sslMode: SslMode.disable)`.',
      );
    }

    final handshake = RawSecureSocket.secure(
      socket,
      subscription: subscription,
      context: settings.securityContext,
      onBadCertificate: settings.sslMode.ignoreCertificateIssues
          ? (_) => true
          : (c) => throw BadCertificateException(c),
    );
    final secureSocket = await handshake.timeout(
      settings.connectTimeout,
      onTimeout: () {
        // Closing the socket ends the handshake. Should it still succeed,
        // close the result too, nothing else can reach it.
        handshake.then((s) => s.close()).ignore();
        throw TimeoutException('SSL handshake timed out');
      },
    );
    return _rawSocketChannel(secureSocket);
  } catch (_) {
    // `PgConnectionImplementation` hasn't been constructed yet, so
    // `connect()`'s own cleanup can't reach this socket.
    socket.close().ignore();
    rethrow;
  }
}

/// Reads from and writes to [socket] the way a [Socket] would. `dart:io` has
/// no public way to wrap a [RawSocket] in a [Socket].
///
/// Closing the sink closes [socket] in both directions, like
/// [Socket.destroy].
(Stream<Uint8List>, StreamSink<List<int>>) _rawSocketChannel(RawSocket socket) {
  final pendingWrites = ListQueue<List<int>>();
  var writeOffset = 0;
  var closed = false;
  late final StreamSubscription<RawSocketEvent> events;

  final incoming = StreamController<Uint8List>(
    onPause: () => socket.readEventsEnabled = false,
    onResume: () => socket.readEventsEnabled = true,
    onCancel: () {
      if (!closed) {
        socket.shutdown(SocketDirection.receive);
      }
    },
  );

  void close() {
    if (closed) {
      return;
    }
    closed = true;
    pendingWrites.clear();
    incoming.close().ignore();
    socket.close().ignore();
  }

  void writePending() {
    try {
      while (pendingWrites.isNotEmpty) {
        final chunk = pendingWrites.first;
        writeOffset += socket.write(chunk, writeOffset);
        if (writeOffset < chunk.length) {
          socket.writeEventsEnabled = true;
          return;
        }
        pendingWrites.removeFirst();
        writeOffset = 0;
      }
    } catch (e, s) {
      if (!incoming.isClosed) {
        incoming.addError(e, s);
      }
      close();
    }
  }

  events = socket.listen(
    (event) {
      switch (event) {
        case RawSocketEvent.read:
          final data = socket.read();
          if (data != null && !incoming.isClosed) {
            incoming.add(data);
          }
        case RawSocketEvent.write:
          writePending();
        case RawSocketEvent.readClosed:
          incoming.close().ignore();
        case RawSocketEvent.closed:
          close();
      }
    },
    onError: (Object e, StackTrace s) {
      if (!incoming.isClosed) {
        incoming.addError(e, s);
      }
      close();
    },
    onDone: close,
  );

  final outgoing = StreamController<List<int>>(sync: true);
  outgoing.stream.listen(
    (data) {
      if (closed) {
        return;
      }
      pendingWrites.add(data);
      if (pendingWrites.length == 1) {
        writePending();
      }
    },
    onDone: () {
      close();
      events.cancel().ignore();
    },
  );

  return (incoming.stream, outgoing.sink);
}
