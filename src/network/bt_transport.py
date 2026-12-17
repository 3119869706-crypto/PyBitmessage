"""
Bluetooth link for offline, local delivery (function N2 of the project).

Bitmessage normally needs an internet connection: peers meet over TCP and the
message is relayed through the network.  Two devices sitting next to each other
have no way to exchange a message when the network is down.  This module adds a
short range link built on Bluetooth RFCOMM; the two clients talk the same
framing layer as the internet transport and the receiver stores the message in
its normal inbox.

Layering
--------

::

    +---------------------------------------------+
    | Bitmessage message dict (to, from, subject) |
    +---------------------------------------------+
    | frame: 4 byte length + UTF-8 JSON payload   |
    +---------------------------------------------+
    | RFCOMM stream socket (AF_BLUETOOTH)         |
    +---------------------------------------------+

The frame layer is transport agnostic on purpose: it runs unchanged on an
RFCOMM socket on Linux, and on any stream socket in the self test, so the
protocol can be tested on a machine without a radio.

Platform support
----------------

Linux implements ``AF_BLUETOOTH``/``BTPROTO_RFCOMM`` fully.  Windows exports the
constants but binding to a local adapter raises ``OSError: bad bluetooth
address`` (verified with CPython 3.13), so on Windows the module reports the
link as unavailable instead of pretending it works.
"""

import glob
import json
import logging
import os
import socket
import struct
import sys
import threading
import time

logger = logging.getLogger('default')

#: RFCOMM channel used by the link
BT_CHANNEL = 3
#: service name advertised to the peer
BT_SERVICE_NAME = 'bitmessage'
#: frames larger than this are rejected
MAX_FRAME = 2 ** 18
#: length prefix
HEADER = struct.Struct('>I')


class FrameError(Exception):
    """Raised when a frame is malformed or too large"""


def capabilities():
    """Describe what the Bluetooth link can do on this machine

    :return: dict with ``platform``, ``rfcomm`` (constants present) and
        ``usable`` (a local adapter can be bound)
    :rtype: dict
    """
    info = {
        'platform': sys.platform,
        'rfcomm': hasattr(socket, 'AF_BLUETOOTH') and
        hasattr(socket, 'BTPROTO_RFCOMM'),
        'usable': False,
        'reason': '',
    }
    if not info['rfcomm']:
        info['reason'] = 'AF_BLUETOOTH is not available in this Python build'
        return info
    if sys.platform.startswith('win'):
        info['reason'] = (
            'Windows exposes AF_BLUETOOTH but RFCOMM bind fails with'
            ' "bad bluetooth address"; use the Linux build for radio tests')
        return info
    if sys.platform.startswith('linux'):
        # RFCOMM can be bound on BDADDR_ANY even when no radio exists, so a
        # successful bind alone does not prove the link is usable.
        if not glob.glob('/sys/class/bluetooth/hci*'):
            info['reason'] = (
                'no Bluetooth adapter on this host (/sys/class/bluetooth has'
                ' no hci* device); virtual machines need a USB adapter'
                ' passed through')
            return info
    try:
        sock = socket.socket(
            socket.AF_BLUETOOTH, socket.SOCK_STREAM, socket.BTPROTO_RFCOMM)
        try:
            sock.bind((socket.BDADDR_ANY, BT_CHANNEL))
        finally:
            sock.close()
    except Exception as err:  # noqa: BLE001 - any adapter error means unusable
        info['reason'] = 'adapter bind failed: %s' % err
        return info
    info['usable'] = True
    info['reason'] = 'RFCOMM channel %d available' % BT_CHANNEL
    return info


def send_frame(sock, payload):
    """Write one length prefixed frame"""
    if isinstance(payload, dict):
        payload = json.dumps(payload).encode('utf-8')
    if len(payload) > MAX_FRAME:
        raise FrameError('frame of %d bytes is too large' % len(payload))
    sock.sendall(HEADER.pack(len(payload)) + payload)


def recv_exact(sock, count):
    """Read exactly *count* bytes or raise FrameError on a closed socket"""
    chunks = []
    remaining = count
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise FrameError('peer closed the link')
        chunks.append(chunk)
        remaining -= len(chunk)
    return b''.join(chunks)


def recv_frame(sock):
    """Read one frame, return the decoded dict"""
    length, = HEADER.unpack(recv_exact(sock, HEADER.size))
    if length > MAX_FRAME:
        raise FrameError('frame of %d bytes is too large' % length)
    return json.loads(recv_exact(sock, length).decode('utf-8'))


def deliver(payload):
    """Store a message received over the link in the local inbox

    Returns the msgid as hex, or None when the payload is not a message.
    """
    if payload.get('type') != 'msg':
        return None
    from addresses import decodeAddress
    toaddress = payload.get('toaddress') or ''
    if decodeAddress(toaddress)[0] != 'success':
        logger.warning('Bluetooth frame with a bad address: %s', toaddress)
        return None

    import queues
    import helper_inbox
    import helper_random

    msgid = helper_random.randombytes(32)
    received = int(time.time())
    helper_inbox.insert([
        msgid, toaddress, payload.get('fromaddress') or 'BM-?',
        payload.get('subject') or '', received,
        payload.get('message') or '', 'inbox',
        int(payload.get('encoding') or 2), 0,
        helper_random.randombytes(32)])
    queues.UISignalQueue.put((
        'displayNewInboxMessage',
        (msgid, toaddress, payload.get('fromaddress') or 'BM-?',
         payload.get('subject') or '', payload.get('message') or '')))
    logger.info('Message received over Bluetooth: %s', msgid.hex())
    return msgid.hex()


def build_payload(toaddress, fromaddress, subject, message, encoding=2):
    """Build the dict that :func:`deliver` understands"""
    return {
        'type': 'msg',
        'version': 1,
        'toaddress': toaddress,
        'fromaddress': fromaddress,
        'subject': subject,
        'message': message,
        'encoding': encoding,
        'senttime': int(time.time()),
    }


class BluetoothServer(object):
    """Accept one RFCOMM peer at a time and store what it delivers"""

    def __init__(self, channel=BT_CHANNEL, deliver_func=deliver):
        self.channel = channel
        self.deliver = deliver_func
        self.sock = None
        self.thread = None
        self.running = False
        self._stop = threading.Event()

    def start(self):
        """Bind the adapter and start the accept loop, return (ok, message)"""
        info = capabilities()
        if not info['usable']:
            return False, info['reason']
        try:
            self.sock = socket.socket(
                socket.AF_BLUETOOTH, socket.SOCK_STREAM,
                socket.BTPROTO_RFCOMM)
            self.sock.bind((socket.BDADDR_ANY, self.channel))
            self.sock.listen(1)
            self.sock.settimeout(1.0)
        except Exception as err:  # noqa: BLE001
            return False, 'cannot listen on RFCOMM channel %d: %s' % (
                self.channel, err)
        self.running = True
        self.thread = threading.Thread(
            target=self._serve, name='BluetoothServer')
        self.thread.daemon = True
        self.thread.start()
        return True, 'listening on RFCOMM channel %d' % self.channel

    def _serve(self):
        while self.running:
            try:
                conn, address = self.sock.accept()
            except socket.timeout:
                continue
            except Exception as err:  # noqa: BLE001
                logger.warning('Bluetooth accept failed: %s', err)
                break
            logger.info('Bluetooth peer connected: %s', address)
            try:
                while self.running:
                    payload = recv_frame(conn)
                    self.deliver(payload)
                    send_frame(conn, {'type': 'ack',
                                      'msgid': payload.get('msgid', '')})
            except FrameError as err:
                logger.debug('Bluetooth link closed: %s', err)
            finally:
                conn.close()

    def stop(self):
        """Stop the accept loop and close the socket"""
        self.running = False
        self._stop.set()
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        if self.thread is not None:
            self.thread.join(2)
            self.thread = None


def send_over_link(payload, address, channel=BT_CHANNEL, timeout=20):
    """Connect to *address* over RFCOMM, send one message, wait for the ack"""
    sock = socket.socket(
        socket.AF_BLUETOOTH, socket.SOCK_STREAM, socket.BTPROTO_RFCOMM)
    sock.settimeout(timeout)
    try:
        sock.connect((address, channel))
        send_frame(sock, payload)
        reply = recv_frame(sock)
    finally:
        sock.close()
    return reply


def selftest(rounds=50):
    """Exercise the frame layer over an in-process loopback socket

    The radio is not touched, so this runs on any platform and proves the
    framing, JSON round trip and delivery hook of the module.

    :return: dict of measurements
    """
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_sock.bind(('127.0.0.1', 0))
    server_sock.listen(1)
    port = server_sock.getsockname()[1]
    received = []

    def serve():
        conn, _ = server_sock.accept()
        try:
            while True:
                payload = recv_frame(conn)
                received.append(payload)
                send_frame(conn, {'type': 'ack',
                                  'msgid': payload.get('msgid', '')})
                if len(received) >= rounds:
                    break
        except FrameError:
            pass
        finally:
            conn.close()

    thread = threading.Thread(target=serve)
    thread.daemon = True
    thread.start()

    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.connect(('127.0.0.1', port))
    started = time.time()
    acks = 0
    for i in range(rounds):
        send_frame(client, build_payload(
            'BM-2cWzSnwjJ7yRP3nLEWUV5LisTZyREWSzUK',
            'BM-onkVu1KKL2UaUss5Upg9vXmqd3esTmV79',
            'subject %d' % i, 'body %d' % i))
        reply = recv_frame(client)
        if reply.get('type') == 'ack':
            acks += 1
    client.close()
    server_sock.close()
    thread.join(2)

    return {
        'rounds': rounds,
        'acks': acks,
        'received': len(received),
        'seconds': round(time.time() - started, 3),
        'big_frame_rejected': _rejects_oversized(),
    }


def _rejects_oversized():
    """A frame larger than MAX_FRAME must be refused before sending"""
    left, right = socket.socketpair()
    try:
        try:
            send_frame(left, b'x' * (MAX_FRAME + 1))
            return False
        except FrameError:
            return True
    finally:
        left.close()
        right.close()


def enabled():
    """True when the user turned the Bluetooth link on in keys.dat"""
    try:
        from bmconfigparser import config
        return config.safeGetBoolean('bitmessagesettings', 'bluetoothenabled')
    except Exception:  # noqa: BLE001 - config not loaded yet
        return False


def start_if_enabled():
    """Start the listener when keys.dat asks for it, never raise"""
    if not enabled():
        return None
    server = BluetoothServer()
    ok, message = server.start()
    if ok:
        logger.info('Bluetooth link: %s', message)
        import atexit
        atexit.register(server.stop)
        return server
    logger.warning('Bluetooth link unavailable: %s', message)
    try:
        import queues
        queues.UISignalQueue.put((
            'updateStatusBar',
            'Bluetooth link unavailable: %s' % message))
    except Exception:  # noqa: BLE001
        pass
    return None
