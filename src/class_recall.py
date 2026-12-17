"""
Message recall (function N3 of the project).

When a message has already been delivered there is no way to take it back: the
recipient holds a copy.  This module implements the next best thing, a signed
recall notice that the recipient's client accepts only when

* the notice names a message that really sits in the local inbox,
* the notice was signed by the same identity that sent that message (the
  signing key is checked against the ``pubkeys`` row of the sender), and
* the signature itself verifies over the message id.

The receiver never deletes anything silently; it marks the inbox row as
recalled and keeps the ciphertext, so the history stays auditable.

Wire format of the object, all integers big endian varints unless stated::

    nonce            8 bytes   proof of work
    time             8 bytes   embedded time
    object type      4 bytes   protocol.OBJECT_RECALL
    version          varint    1
    stream           varint
    msgid           32 bytes   id of the message being withdrawn
    signature length varint
    signature        DER, ECDSA over time|type|version|stream|msgid
    key length       varint
    signing key      64 bytes  X9.62 point without the 0x04 prefix
"""

import hashlib
import logging
import sqlite3
import time
from binascii import hexlify, unhexlify
from struct import pack, unpack

try:
    import defaults
    import highlevelcrypto
    import proofofwork
    import protocol
    import queues
    import state
    from addresses import decodeVarint, encodeVarint
    from bmconfigparser import config
    from helper_sql import sqlExecute, sqlQuery
    from network import invQueue
except ImportError:  # pragma: no cover
    from . import defaults, highlevelcrypto, proofofwork, protocol, queues, state
    from .addresses import decodeVarint, encodeVarint
    from .bmconfigparser import config
    from .helper_sql import sqlExecute, sqlQuery
    from .network import invQueue

logger = logging.getLogger('default')

#: version of the recall object understood by this implementation
RECALL_VERSION = 1
#: how long a recall stays relayed, in seconds (one week)
RECALL_TTL = 7 * 24 * 3600
#: msgid length
MSGID_LEN = 32


def _signing_keys(fromaddress):
    """Return (private key hex, public key bytes) of a local identity"""
    priv_b58 = config.get(fromaddress, 'privsigningkey')
    priv_hex = hexlify(highlevelcrypto.decodeWalletImportFormat(
        priv_b58.encode()))
    # The 0x04 prefix of the public key is not transmitted
    pub = unhexlify(highlevelcrypto.privToPub(priv_hex))[1:]
    return priv_hex, pub


def _digest_alg():
    return config.safeGet('bitmessagesettings', 'digestalg', 'sha256')


def build_object(msgid, fromaddress, stream=1):
    """Assemble a recall object, proof of work included

    :param bytes msgid: id of the message to withdraw
    :param str fromaddress: local identity that sent the original message
    :param int stream: stream number the original message used
    :return: the full object, nonce first
    :rtype: bytes
    """
    priv_hex, pub = _signing_keys(fromaddress)
    embedded_time = int(time.time())

    header = pack('>Q', embedded_time) + pack('>I', protocol.OBJECT_RECALL) \
        + encodeVarint(RECALL_VERSION) + encodeVarint(stream)
    data_to_sign = header + bytes(msgid)
    signature = highlevelcrypto.sign(
        data_to_sign, priv_hex, _digest_alg())

    payload = header + bytes(msgid)
    payload += encodeVarint(len(signature)) + signature
    payload += encodeVarint(len(pub)) + pub

    target = 2 ** 64 / (
        defaults.networkDefaultProofOfWorkNonceTrialsPerByte * (
            len(payload) + 8
            + defaults.networkDefaultPayloadLengthExtraBytes + ((
                RECALL_TTL * (
                    len(payload) + 8
                    + defaults.networkDefaultPayloadLengthExtraBytes
                )) / (2 ** 16))
        ))
    initial_hash = hashlib.sha512(payload).digest()
    _, nonce = proofofwork.run(target, initial_hash)
    return pack('>Q', nonce) + payload


def send_recall(msgid, fromaddress, stream=1):
    """Build a recall object, publish it, and mark the sent row

    :return: the inventory hash of the recall object
    :rtype: bytes
    """
    msgid = bytes(msgid)
    obj = build_object(msgid, fromaddress, stream)
    inventory_hash = highlevelcrypto.calculateInventoryHash(obj)
    state.Inventory[inventory_hash] = (
        protocol.OBJECT_RECALL, stream, obj, int(time.time()), '')
    invQueue.put((stream, inventory_hash))
    logger.info('Broadcasting recall object %s', hexlify(inventory_hash))

    rowcount = sqlExecute(
        '''UPDATE sent SET recalled=1, lastactiontime=? WHERE msgid=?''',
        int(time.time()), sqlite3.Binary(msgid))
    if rowcount < 1:
        sqlExecute(
            '''UPDATE sent SET recalled=1, lastactiontime=? WHERE msgid=CAST(? AS TEXT)''',
            int(time.time()), msgid)
    return inventory_hash


def _sender_pubkey(fromaddress):
    """Return the 64 byte signing key stored for *fromaddress*, or None"""
    rows = sqlQuery(
        '''SELECT transmitdata FROM pubkeys WHERE address=?''', fromaddress)
    if not rows:
        return None
    data = bytes(rows[0][0])
    position = 0
    for _ in range(2):  # address version, stream number
        if position >= len(data):
            return None
        _, size = decodeVarint(data[position:position + 9])
        position += size
    return data[position:position + 64]


def parse_object(data):
    """Split a recall object into its fields, raise ValueError if malformed"""
    if len(data) < 20 + MSGID_LEN:
        raise ValueError('recall object is too short')
    nonce, embedded_time = unpack('>QQ', bytes(data[:16]))
    object_type, = unpack('>I', bytes(data[16:20]))
    if object_type != protocol.OBJECT_RECALL:
        raise ValueError('not a recall object')

    position = 20
    version, size = decodeVarint(bytes(data[position:position + 9]))
    position += size
    stream, size = decodeVarint(bytes(data[position:position + 9]))
    position += size
    msgid = bytes(data[position:position + MSGID_LEN])
    position += MSGID_LEN
    sig_len, size = decodeVarint(bytes(data[position:position + 9]))
    position += size
    signature = bytes(data[position:position + sig_len])
    position += sig_len
    key_len, size = decodeVarint(bytes(data[position:position + 9]))
    position += size
    pubkey = bytes(data[position:position + key_len])

    return {
        'nonce': nonce,
        'time': embedded_time,
        'version': version,
        'stream': stream,
        'msgid': msgid,
        'signature': signature,
        'pubkey': pubkey,
        'signed': bytes(data[8:20]) + encodeVarint(version)
        + encodeVarint(stream) + msgid,
    }


def process_recall(data):
    """Handle an incoming recall object

    :return: one of ``ok``, ``unknown``, ``unauthenticated``, ``bad_signature``
    :rtype: str
    """
    fields = parse_object(data)
    msgid = fields['msgid']

    rows = sqlQuery(
        '''SELECT fromaddress FROM inbox WHERE msgid=?''',
        sqlite3.Binary(msgid))
    if not rows:
        rows = sqlQuery(
            '''SELECT fromaddress FROM inbox WHERE msgid=CAST(? AS TEXT)''',
            msgid)
    if not rows:
        logger.info(
            'Recall for an unknown message %s, ignored', hexlify(msgid))
        return 'unknown'

    fromaddress = rows[0][0]
    if isinstance(fromaddress, bytes):
        fromaddress = fromaddress.decode('utf-8', 'replace')

    stored_key = _sender_pubkey(fromaddress)
    if not stored_key:
        logger.warning(
            'Cannot authenticate recall for %s: pubkey of %s is unknown',
            hexlify(msgid), fromaddress)
        return 'unauthenticated'
    if stored_key != fields['pubkey']:
        logger.warning(
            'Recall for %s claims a signing key that does not belong to %s',
            hexlify(msgid), fromaddress)
        return 'unauthenticated'

    if not highlevelcrypto.verify(
            fields['signed'], fields['signature'],
            hexlify(b'\x04' + stored_key),
            _digest_alg()):
        logger.warning(
            'Bad signature on recall for %s', hexlify(msgid))
        return 'bad_signature'

    sqlExecute(
        '''UPDATE inbox SET recalled=1, recalledtime=? WHERE msgid=?''',
        int(time.time()), sqlite3.Binary(msgid))
    logger.info('Message %s was recalled by %s', hexlify(msgid), fromaddress)
    queues.UISignalQueue.put(('messageRecalled', msgid))
    return 'ok'
