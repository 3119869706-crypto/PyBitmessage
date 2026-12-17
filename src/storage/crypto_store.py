"""
Local sensitive data encryption.

The keystore (``keys.dat``) holds the private signing and encryption keys of
every identity in plain text, and the message store (``messages.dat``) holds
message subjects and bodies in plain text as well.  Copying either file is
enough to impersonate the user or to read the whole history.

This module implements the crypto part of the fix: a passphrase is stretched
with PBKDF2-HMAC-SHA256 into a 32 byte master key, and every sensitive value is
encrypted with AES-256-GCM.  The master key lives in memory only and is dropped
on exit.

Two formats are used, both self describing so that a value can be recognised
without the key:

* text values (INI options, SQLite text columns) get the ``ENC1:`` prefix
  followed by base64 of ``nonce || ciphertext``;
* binary values get the ``BMENC1\\x00`` magic followed by ``nonce || ciphertext``.

Values that do not carry a prefix are treated as plain text, which keeps the
upgrade path simple: a half migrated file is always readable.
"""

import base64
import os
import shutil
import time

from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes as _random_bytes

#: PBKDF2 iterations.  Stored alongside the data so it can be raised later.
KDF_ITERATIONS = 200000
#: Salt length for the KDF.
SALT_BYTES = 16
#: GCM nonce length (96 bit, the size GCM is defined for).
NONCE_BYTES = 12
#: Master key length, 32 bytes = AES-256.
KEY_BYTES = 32
#: Prefix of an encrypted text value.
TEXT_PREFIX = "ENC1:"
#: Magic of an encrypted binary value.
BLOB_PREFIX = b"BMENC1\x00"
#: Known plaintext encrypted to a check blob, used to verify a passphrase
#: without touching real data.
CHECK_PLAINTEXT = b"bitmessage-local-encryption-check"


class VaultLocked(RuntimeError):
    """Raised when an encrypted value is touched while the vault is locked."""


def derive_key(passphrase, salt, iterations=KDF_ITERATIONS):
    """Derive the master key from a passphrase and a salt"""
    if isinstance(passphrase, str):
        passphrase = passphrase.encode("utf-8")
    return PBKDF2(
        passphrase, salt, dkLen=KEY_BYTES, count=iterations,
        hmac_hash_module=SHA256)


def _gcm(key, nonce):
    return AES.new(key, AES.MODE_GCM, nonce=nonce)


class _Vault(object):
    """Process wide holder of the master key"""

    def __init__(self):
        self._key = None
        self._salt = None
        self._iterations = KDF_ITERATIONS

    # -- state ---------------------------------------------------------
    @property
    def unlocked(self):
        """True when a master key is available"""
        return self._key is not None

    @property
    def salt(self):
        """Salt used for the current key"""
        return self._salt

    @property
    def iterations(self):
        """KDF iterations used for the current key"""
        return self._iterations

    def lock(self):
        """Forget the master key"""
        self._key = None
        self._salt = None

    def unlock(self, passphrase, salt=None, iterations=KDF_ITERATIONS):
        """Derive and keep the master key, return a check blob"""
        if salt is None:
            salt = _random_bytes(SALT_BYTES)
        self._salt = salt
        self._iterations = iterations or KDF_ITERATIONS
        self._key = derive_key(passphrase, salt, self._iterations)
        return self.make_check_blob()

    # -- primitives ----------------------------------------------------
    def make_check_blob(self):
        """Encrypt the known plaintext with the current key"""
        if not self.unlocked:
            raise VaultLocked("vault is locked")
        nonce = _random_bytes(NONCE_BYTES)
        cipher = _gcm(self._key, nonce)
        ciphertext, tag = cipher.encrypt_and_digest(CHECK_PLAINTEXT)
        return nonce + tag + ciphertext

    def verify(self, blob):
        """Return True when *blob* was produced by the current key"""
        if not self.unlocked or not blob:
            return False
        blob = bytes(blob)
        if len(blob) < NONCE_BYTES + 16:
            return False
        nonce = blob[:NONCE_BYTES]
        tag = blob[NONCE_BYTES:NONCE_BYTES + 16]
        ciphertext = blob[NONCE_BYTES + 16:]
        try:
            return _gcm(self._key, nonce).decrypt_and_verify(ciphertext, tag) \
                == CHECK_PLAINTEXT
        except ValueError:
            return False

    def encrypt_bytes(self, plain):
        """Encrypt bytes, returning magic + nonce + tag + ciphertext"""
        if not self.unlocked:
            raise VaultLocked("vault is locked")
        nonce = _random_bytes(NONCE_BYTES)
        cipher = _gcm(self._key, nonce)
        ciphertext, tag = cipher.encrypt_and_digest(bytes(plain))
        return BLOB_PREFIX + nonce + tag + ciphertext

    def decrypt_bytes(self, stored):
        """Decrypt a value produced by :meth:`encrypt_bytes`"""
        if not self.unlocked:
            raise VaultLocked("vault is locked")
        raw = bytes(stored)
        body = raw[len(BLOB_PREFIX):]
        nonce = body[:NONCE_BYTES]
        tag = body[NONCE_BYTES:NONCE_BYTES + 16]
        ciphertext = body[NONCE_BYTES + 16:]
        return _gcm(self._key, nonce).decrypt_and_verify(ciphertext, tag)

    def encrypt_text(self, plain):
        """Encrypt text, returning prefix + base64 of nonce + tag + ciphertext"""
        if not self.unlocked:
            raise VaultLocked("vault is locked")
        if isinstance(plain, bytes):
            plain = plain.decode("utf-8", "replace")
        nonce = _random_bytes(NONCE_BYTES)
        cipher = _gcm(self._key, nonce)
        ciphertext, tag = cipher.encrypt_and_digest(plain.encode("utf-8"))
        return TEXT_PREFIX + base64.b64encode(
            nonce + tag + ciphertext).decode("ascii")

    def decrypt_text(self, stored):
        """Decrypt a value produced by :meth:`encrypt_text`"""
        if not self.unlocked:
            raise VaultLocked("vault is locked")
        text = stored.decode("ascii") if isinstance(stored, bytes) else stored
        body = base64.b64decode(text[len(TEXT_PREFIX):].encode("ascii"))
        nonce = body[:NONCE_BYTES]
        tag = body[NONCE_BYTES:NONCE_BYTES + 16]
        ciphertext = body[NONCE_BYTES + 16:]
        return _gcm(self._key, nonce).decrypt_and_verify(
            ciphertext, tag).decode("utf-8")


vault = _Vault()


def is_encrypted_text(value):
    """True when *value* carries the encrypted text prefix"""
    if isinstance(value, bytes):
        try:
            value = value.decode("ascii")
        except UnicodeDecodeError:
            return False
    return isinstance(value, str) and value.startswith(TEXT_PREFIX)


def is_encrypted_bytes(value):
    """True when *value* carries the encrypted binary magic"""
    return isinstance(value, (bytes, bytearray)) and \
        bytes(value).startswith(BLOB_PREFIX)


def encrypt_text(value):
    """Encrypt if possible, otherwise return the value unchanged

    Returning the input unchanged keeps the callers simple: encryption is only
    active once the user has enabled it and unlocked the vault.
    """
    if value in (None, '') or not vault.unlocked or is_encrypted_text(value):
        return value
    return vault.encrypt_text(value)


def decrypt_text(value):
    """Decrypt if the value is encrypted, otherwise return it unchanged"""
    if not is_encrypted_text(value):
        return value
    if not vault.unlocked:
        raise VaultLocked("encrypted value found but vault is locked")
    return vault.decrypt_text(value)


def encrypt_bytes(value):
    """Encrypt a blob if possible, otherwise return it unchanged"""
    if not value or not vault.unlocked or is_encrypted_bytes(value):
        return value
    return vault.encrypt_bytes(value)


def decrypt_bytes(value):
    """Decrypt a blob if encrypted, otherwise return it unchanged"""
    if not is_encrypted_bytes(value):
        return value
    if not vault.unlocked:
        raise VaultLocked("encrypted value found but vault is locked")
    return vault.decrypt_bytes(value)


def backup_file(path):
    """Copy *path* to a timestamped backup and return the backup path"""
    if not path or not os.path.exists(path):
        return None
    stamp = time.strftime('%Y%m%d%H%M%S')
    backup = '%s.bak-%s' % (path, stamp)
    index = 1
    while os.path.exists(backup):
        backup = '%s.bak-%s-%d' % (path, stamp, index)
        index += 1
    shutil.copyfile(path, backup)
    return backup


def get_random_bytes(count):
    """Return *count* cryptographically random bytes"""
    return _random_bytes(count)


def hextl(value):
    """Hex encode bytes for storage in a text option"""
    return bytes(value).hex()


def new_plain_parser():
    """A config parser without interpolation, used to write keys.dat

    Raw values (private keys, base64 blobs) may contain characters that the
    default interpolation would choke on, so the writer uses a raw parser.
    """
    from six.moves import configparser

    parser = configparser.RawConfigParser()
    parser.optionxform = str
    return parser
