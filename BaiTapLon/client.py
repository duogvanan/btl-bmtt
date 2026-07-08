import socket
import threading
import json
import base64
import os
import uuid

from crypto.aes_gcm import AESGCMCipher
from crypto.rsa_oaep import RSAOAEP
from crypto.signature import RSASignature
from datetime import datetime

SERVER_IP = "127.0.0.1"
SERVER_PORT = 9999

client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
SESSION_ID = str(uuid.uuid4())
SEQUENCE_NUMBER = 0
CURRENT_USER = None


# ==========================
# RECEIVE THREAD
# ==========================
def receive_data():
    while True:
        try:
            data = client.recv(65536)
            if not data:
                break

            payload = json.loads(data.decode())

            print("\n====================")
            print("SERVER RESPONSE")
            print("====================")

            # Nếu là chat -> giải mã
            if payload.get("type") == "chat":

                try:
                    sender = payload["sender"]

                    ciphertext = base64.b64decode(payload["ciphertext"])
                    encrypted_key = base64.b64decode(payload["encrypted_key"])
                    nonce = base64.b64decode(payload["nonce"])
                    signature = base64.b64decode(payload["signature"])

                    # load private key
                    receiver_private = f"keys/{payload['receiver']}_private.pem"

                    if not os.path.exists(receiver_private):
                        print("Receiver private key missing!")
                        continue

                    private_key = RSAOAEP.load_private_key(
                        receiver_private
                    )

                    # decrypt AES key
                    aes_key = RSAOAEP.decrypt(private_key, encrypted_key)

                    # verify signature bằng public key sender
                    sender_pub = RSAOAEP.load_public_key(
                        f"keys/{sender}_public.pem"
                    )

                    print("\n========== VERIFY DEBUG ==========")
                    print("Sender:", sender)
                    print("Ciphertext Length:", len(ciphertext))
                    print("Signature Length:", len(signature))
                    print("==================================")
                    valid = RSASignature.verify(
                        sender_pub,
                        ciphertext,
                        signature
                    )

                    if not valid:
                        print("⚠ SIGNATURE INVALID!")
                        continue

                    # decrypt message
                    message = AESGCMCipher.decrypt(
                        aes_key,
                        nonce,
                        ciphertext
                    )

                    print("📩 NEW SECURE MESSAGE")
                    print("From:", sender)
                    print("Message:", message)

                except Exception as e:
                    print("Decrypt Error:", e)

            else:
                print(json.dumps(payload, indent=4))

        except Exception as e:
            print("Receive Error:", e)
            break


# ==========================
# SEND PACKET
# ==========================
def send_packet(packet):
    client.send(json.dumps(packet).encode())


# ==========================
# REGISTER
# ==========================
def register():
    username = input("Username: ")
    password = input("Password: ")

    # tự sinh RSA key
    private_path, public_path = RSAOAEP.generate_key_pair(username)

    public_key_text = RSAOAEP.read_public_key_text(public_path)

    packet = {
        "type": "register",
        "username": username,
        "password": password,
        "public_key": public_key_text
    }

    send_packet(packet)


# ==========================
# LOGIN
# ==========================
def login():

    global CURRENT_USER

    username = input("Username: ")
    password = input("Password: ")

    CURRENT_USER = username

    packet = {
        "type": "login",
        "username": username,
        "password": password
    }

    send_packet(packet)


# ==========================
# GET PUBLIC KEY
# ==========================
def get_public_key():
    username = input("Target Username: ")

    packet = {
        "type": "get_public_key",
        "username": username
    }

    send_packet(packet)


# ==========================
# SEND SECURE CHAT
# ==========================
def send_chat():

    global SEQUENCE_NUMBER

    if CURRENT_USER is None:
        print("Please login first!")
        return

    SEQUENCE_NUMBER += 1

    sender = CURRENT_USER
    receiver = input("Receiver: ")
    text = input("Message: ")

    # Kiểm tra public key receiver
    public_path = f"keys/{receiver}_public.pem"

    if not os.path.exists(public_path):
        print("Receiver public key not found!")
        return

    # Kiểm tra private key sender
    private_path = f"keys/{sender}_private.pem"

    if not os.path.exists(private_path):
        print("Sender private key not found!")
        return

    # Sinh AES Key
    aes_key = AESGCMCipher.generate_key()

    # Encrypt message
    nonce, ciphertext = AESGCMCipher.encrypt(
        aes_key,
        text
    )

    # Encrypt AES Key bằng RSA
    receiver_pub = RSAOAEP.load_public_key(
        public_path
    )

    encrypted_key = RSAOAEP.encrypt(
        receiver_pub,
        aes_key
    )

    # Load private key sender
    sender_priv = RSAOAEP.load_private_key(
        private_path
    )

    # Ký ciphertext
    signature = RSASignature.sign(
        sender_priv,
        ciphertext
    )

    # ===== DEBUG =====
    local_verify = RSASignature.verify(
        RSAOAEP.load_public_key(
            f"keys/{sender}_public.pem"
        ),
        ciphertext,
        signature
    )

    print("\n========== LOCAL VERIFY ==========")
    print(local_verify)
    print("==================================\n")

    packet = {

        "type": "chat",

        "sender": sender,
        "receiver": receiver,

        "message_id": str(uuid.uuid4()),

        "session_id": SESSION_ID,

        "sequence_number": SEQUENCE_NUMBER,

        "timestamp": datetime.now().isoformat(),

        "ciphertext": base64.b64encode(
            ciphertext
        ).decode(),

        "encrypted_key": base64.b64encode(
            encrypted_key
        ).decode(),

        "nonce": base64.b64encode(
            nonce
        ).decode(),

        "signature": base64.b64encode(
            signature
        ).decode()
    }

    send_packet(packet)


# ==========================
# LOGOUT
# ==========================
def logout():
    send_packet({"type": "logout"})


# ==========================
# MENU
# ==========================
def menu():
    while True:

        print("\n" + "=" * 40)
        print("SECURE CHAT TEST CLIENT")
        print("=" * 40)

        print("1. Register")
        print("2. Login")
        print("3. Get Public Key")
        print("4. Send Chat")
        print("5. Logout")
        print("6. Exit")

        choice = input("Choice: ")

        if choice == "1":
            register()
        elif choice == "2":
            login()
        elif choice == "3":
            get_public_key()
        elif choice == "4":
            send_chat()
        elif choice == "5":
            logout()
        elif choice == "6":
            break


# ==========================
# MAIN
# ==========================
if __name__ == "__main__":

    try:
        client.connect((SERVER_IP, SERVER_PORT))
        print(f"Connected to {SERVER_IP}:{SERVER_PORT}")

        t = threading.Thread(target=receive_data)
        t.daemon = True
        t.start()

        menu()

    except Exception as e:
        print("Connection Error:", e)

    finally:
        client.close()  