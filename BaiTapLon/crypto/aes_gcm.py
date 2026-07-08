# crypto/aes_gcm.py

import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class AESGCMCipher:

    # ==========================
    # GENERATE AES-256 KEY
    # ==========================

    @staticmethod
    def generate_key():

        return AESGCM.generate_key(
            bit_length=256
        )

    # ==========================
    # ENCRYPT
    # ==========================

    @staticmethod
    def encrypt(
        key,
        plaintext
    ):

        if isinstance(
            plaintext,
            str
        ):
            plaintext = plaintext.encode()

        nonce = os.urandom(
            12
        )

        aesgcm = AESGCM(
            key
        )

        ciphertext = aesgcm.encrypt(
            nonce,
            plaintext,
            None
        )

        return (
            nonce,
            ciphertext
        )

    # ==========================
    # DECRYPT
    # ==========================

    @staticmethod
    def decrypt(
        key,
        nonce,
        ciphertext
    ):

        aesgcm = AESGCM(
            key
        )

        plaintext = aesgcm.decrypt(
            nonce,
            ciphertext,
            None
        )

        return plaintext.decode()


# ==========================
# TEST
# ==========================

if __name__ == "__main__":

    key = AESGCMCipher.generate_key()

    print("AES KEY LENGTH:")
    print(len(key) * 8)

    message = "Hello AES-GCM"

    nonce, ciphertext = AESGCMCipher.encrypt(
        key,
        message
    )

    print("\nCiphertext:")
    print(ciphertext)

    plaintext = AESGCMCipher.decrypt(
        key,
        nonce,
        ciphertext
    )

    print("\nPlaintext:")
    print(plaintext)