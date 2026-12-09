
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes


def encrypt(pt: bytes, aad=b''):
    # Generate a fresh key and nonce for this encryption.
    key = get_random_bytes(32)
    nonce = get_random_bytes(12)

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(aad)

    ciphertext, tag = cipher.encrypt_and_digest(pt)

    # Append the authentication tag to the ciphertext.
    return key, nonce, ciphertext + tag


def decrypt(key, nonce, ct, aad=b''):
    # The last 16 bytes contain the authentication tag.
    if len(ct) < 16:
        raise ValueError("Invalid ciphertext")

    ciphertext = ct[:-16]
    tag = ct[-16:]

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(aad)

    return cipher.decrypt_and_verify(ciphertext, tag)
