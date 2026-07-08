# crypto/signature.py

import os
import sys

# Thêm thư mục gốc vào PYTHONPATH
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(CURRENT_DIR)

if ROOT_DIR not in sys.path:
    sys.path.append(ROOT_DIR)

from crypto.rsa_oaep import RSAOAEP

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding


class RSASignature:

    # ==========================
    # SIGN MESSAGE
    # ==========================
    @staticmethod
    def sign(private_key, message):

        if isinstance(message, str):
            message = message.encode("utf-8")

        signature = private_key.sign(

            message,

            padding.PSS(
                mgf=padding.MGF1(
                    hashes.SHA256()
                ),
                salt_length=padding.PSS.MAX_LENGTH
            ),

            hashes.SHA256()
        )

        return signature

    # ==========================
    # VERIFY SIGNATURE
    # ==========================
    @staticmethod
    def verify(
        public_key,
        message,
        signature
    ):

        try:

            if isinstance(message, str):
                message = message.encode("utf-8")

            public_key.verify(

                signature,

                message,

                padding.PSS(
                    mgf=padding.MGF1(
                        hashes.SHA256()
                    ),
                    salt_length=padding.PSS.MAX_LENGTH
                ),

                hashes.SHA256()
            )

            return True

        except Exception:
            return False


# ==========================
# TEST
# ==========================

if __name__ == "__main__":

    print("=" * 50)
    print("RSA-PSS DIGITAL SIGNATURE TEST")
    print("=" * 50)

    username = "sign_test"

    private_path = f"keys/{username}_private.pem"
    public_path = f"keys/{username}_public.pem"

    # Nếu chưa có key thì tạo
    if not os.path.exists(private_path):

        print("Generating RSA Key Pair...")

        RSAOAEP.generate_key_pair(
            username
        )

    private_key = RSAOAEP.load_private_key(
        private_path
    )

    public_key = RSAOAEP.load_public_key(
        public_path
    )

    message = "Hello Digital Signature"

    print("\nOriginal Message:")
    print(message)

    signature = RSASignature.sign(
        private_key,
        message
    )

    print("\nSignature Length:")
    print(len(signature), "bytes")

    result = RSASignature.verify(
        public_key,
        message,
        signature
    )

    print("\nVerify Result:")
    print(result)

    # Test sửa nội dung
    fake_message = "Hello Hacker"

    fake_result = RSASignature.verify(
        public_key,
        fake_message,
        signature
    )

    print("\nVerify Modified Message:")
    print(fake_result)

    print("\nDone.")