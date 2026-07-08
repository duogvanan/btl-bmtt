# crypto/rsa_oaep.py

import os

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric import padding

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization


class RSAOAEP:

    # ==========================
    # GENERATE KEY PAIR
    # ==========================

    @staticmethod
    def generate_key_pair(username):

        os.makedirs(
            "keys",
            exist_ok=True
        )

        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )

        public_key = private_key.public_key()

        private_path = (
            f"keys/{username}_private.pem"
        )

        public_path = (
            f"keys/{username}_public.pem"
        )

        with open(
            private_path,
            "wb"
        ) as f:

            f.write(

                private_key.private_bytes(

                    encoding=
                    serialization.Encoding.PEM,

                    format=
                    serialization.PrivateFormat.
                    PKCS8,

                    encryption_algorithm=
                    serialization.NoEncryption()
                )
            )

        with open(
            public_path,
            "wb"
        ) as f:

            f.write(

                public_key.public_bytes(

                    encoding=
                    serialization.Encoding.PEM,

                    format=
                    serialization.PublicFormat.
                    SubjectPublicKeyInfo
                )
            )

        return (
            private_path,
            public_path
        )

    # ==========================
    # LOAD PRIVATE KEY
    # ==========================

    @staticmethod
    def load_private_key(path):

        with open(
            path,
            "rb"
        ) as f:

            return serialization.load_pem_private_key(
                f.read(),
                password=None
            )

    # ==========================
    # LOAD PUBLIC KEY
    # ==========================

    @staticmethod
    def load_public_key(path):

        with open(
            path,
            "rb"
        ) as f:

            return serialization.load_pem_public_key(
                f.read()
            )

    # ==========================
    # READ PUBLIC KEY TEXT
    # ==========================

    @staticmethod
    def read_public_key_text(path):

        with open(
            path,
            "r",
            encoding="utf-8"
        ) as f:

            return f.read()

    # ==========================
    # RSA ENCRYPT
    # ==========================

    @staticmethod
    def encrypt(
        public_key,
        plaintext
    ):

        ciphertext = public_key.encrypt(

            plaintext,

            padding.OAEP(

                mgf=
                padding.MGF1(
                    algorithm=hashes.SHA256()
                ),

                algorithm=
                hashes.SHA256(),

                label=None
            )
        )

        return ciphertext

    # ==========================
    # RSA DECRYPT
    # ==========================

    @staticmethod
    def decrypt(
        private_key,
        ciphertext
    ):

        plaintext = private_key.decrypt(

            ciphertext,

            padding.OAEP(

                mgf=
                padding.MGF1(
                    algorithm=hashes.SHA256()
                ),

                algorithm=
                hashes.SHA256(),

                label=None
            )
        )

        return plaintext


# ==========================
# TEST
# ==========================

if __name__ == "__main__":

    RSAOAEP.generate_key_pair(
        "testuser"
    )

    private_key = RSAOAEP.load_private_key(
        "keys/testuser_private.pem"
    )

    public_key = RSAOAEP.load_public_key(
        "keys/testuser_public.pem"
    )

    message = b"Hello RSA OAEP"

    encrypted = RSAOAEP.encrypt(
        public_key,
        message
    )

    decrypted = RSAOAEP.decrypt(
        private_key,
        encrypted
    )

    print(
        decrypted.decode()
    )