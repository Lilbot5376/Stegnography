"""
crypto_utils.py
----------------
Handles password-based AES-GCM encryption/decryption of the secret message
before it gets embedded into the image. AES-GCM gives us confidentiality
AND integrity -- if the wrong password is used, decryption fails cleanly
instead of returning garbage bytes.
"""

from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes
from Crypto.Hash import SHA256

SALT_SIZE = 16      # bytes
NONCE_SIZE = 16      # bytes (GCM nonce)
TAG_SIZE = 16      # bytes (GCM auth tag)
KEY_SIZE = 32      # 256-bit AES key
PBKDF2_ITERATIONS = 200_000


def _derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 256-bit AES key from a password + salt using PBKDF2-HMAC-SHA256."""
    return PBKDF2(
        password.encode("utf-8"),
        salt,
        dkLen=KEY_SIZE,
        count=PBKDF2_ITERATIONS,
        hmac_hash_module=SHA256,
    )


def encrypt_message(plaintext: str, password: str) -> bytes:
    """
    Encrypts plaintext with a password.

    Output layout (all concatenated into one bytes object):
        [salt (16 bytes)] [nonce (16 bytes)] [tag (16 bytes)] [ciphertext (variable)]

    This whole blob is what actually gets hidden inside the image.
    """
    salt = get_random_bytes(SALT_SIZE)
    key = _derive_key(password, salt)

    cipher = AES.new(key, AES.MODE_GCM, nonce=get_random_bytes(NONCE_SIZE))
    ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode("utf-8"))

    return salt + cipher.nonce + tag + ciphertext


def decrypt_message(blob: bytes, password: str) -> str:
    """
    Reverses encrypt_message(). Raises ValueError if the password is wrong
    or the data has been tampered with / corrupted (GCM tag check fails).
    """
    if len(blob) < SALT_SIZE + NONCE_SIZE + TAG_SIZE:
        raise ValueError("Extracted data is too short to be valid — wrong image or no hidden data.")

    salt = blob[:SALT_SIZE]
    nonce = blob[SALT_SIZE:SALT_SIZE + NONCE_SIZE]
    tag = blob[SALT_SIZE + NONCE_SIZE:SALT_SIZE + NONCE_SIZE + TAG_SIZE]
    ciphertext = blob[SALT_SIZE + NONCE_SIZE + TAG_SIZE:]

    key = _derive_key(password, salt)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)

    try:
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError:
        raise ValueError("Decryption failed — wrong password or corrupted/tampered data.")

    return plaintext.decode("utf-8")
