"""Two-machine Bluetooth check for the Bitmessage link.

Run this on both laptops before the presentation to prove the radio path works
without touching the message database.

Receiver:
    .venv\\Scripts\\python.exe bt_peer_test.py server
    -> prints "address = AA:BB:CC:DD:EE:FF  channel = N", keep it running

Sender (on the other laptop):
    .venv\\Scripts\\python.exe bt_peer_test.py client AA:BB:CC:DD:EE:FF N

The two machines must be paired in the OS Bluetooth settings first.
"""

import os
import socket
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'src'))

from network import bt_transport  # noqa: E402


def serve():
    info = bt_transport.capabilities()
    print('capabilities:', info)
    if not info['usable']:
        print('Bluetooth not usable:', info['reason'])
        return 1
    server = bt_transport.BluetoothServer()
    ok, message = server.start()
    print('start:', ok, message)
    if not ok:
        return 1
    print('')
    print('  address = %s' % server.address)
    print('  channel = %d' % server.channel)
    print('')
    print('On the other laptop run:')
    print('  bt_peer_test.py client %s %d' % (server.address, server.channel))
    print('Waiting for a peer, Ctrl+C to stop ...')
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
    return 0


def client(address, channel):
    payload = bt_transport.build_payload(
        'BM-2cWzSnwjJ7yRP3nLEWUV5LisTZyREWSzUK',
        'BM-onkVu1KKL2UaUss5Upg9vXmqd3esTmV79',
        'BT link check', 'hello from the sender')
    print('connecting to %s channel %d ...' % (address, channel))
    started = time.time()
    reply = bt_transport.send_over_link(payload, address, channel, timeout=25)
    print('ack after %.2fs: %s' % (time.time() - started, reply))
    return 0


def main(argv):
    if len(argv) >= 2 and argv[1] == 'server':
        return serve()
    if len(argv) == 4 and argv[1] == 'client':
        return client(argv[2], int(argv[3]))
    print('usage: bt_peer_test.py server')
    print('       bt_peer_test.py client ADDRESS CHANNEL')
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))