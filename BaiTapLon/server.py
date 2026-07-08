import socket
import threading
import json
import os
import logging

from database import Database
from auth_protocol import (
    register_user,
    login_user,
    get_public_key
)

# ==========================
# CONFIG
# ==========================

HOST = "0.0.0.0"
PORT = 9999

# ==========================
# FOLDER
# ==========================

os.makedirs("logs", exist_ok=True)
os.makedirs("keys", exist_ok=True)

# ==========================
# LOGGING
# ==========================

logging.basicConfig(
    filename="logs/server.log",
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)

# ==========================
# DATABASE
# ==========================

db = Database()

# ==========================
# CLIENT STORAGE
# ==========================

online_users = {}
processed_messages = set()

# ==========================
# SEND JSON
# ==========================

def send_json(client, data):

    try:
        message = json.dumps(data)
        client.send(message.encode())

    except Exception as e:
        print("Send Error:", e)

# ==========================
# ONLINE LIST
# ==========================

def broadcast_online_users():

    packet = {
        "type": "online_users",
        "users": list(online_users.keys())
    }

    for client in online_users.values():

        try:
            send_json(client, packet)
        except:
            pass

# ==========================
# REPLAY CHECK
# ==========================

def is_replay(message_id):

    if message_id in processed_messages:
        return True

    processed_messages.add(message_id)
    return False

# ==========================
# FORWARD CHAT
# ==========================

def forward_chat(payload):

    receiver = payload["receiver"]

    if receiver not in online_users:

        logging.warning(
            f"Receiver offline: {receiver}"
        )

        return

    message_id = payload["message_id"]

    if is_replay(message_id):

        logging.warning(
            f"Replay Attack: {message_id}"
        )

        return

    db.save_message(
        payload["sender"],
        payload["receiver"],
        payload["message_id"],
        payload["session_id"],
        payload["sequence_number"],
        payload["timestamp"]
    )

    receiver_socket = online_users[receiver]

    send_json(
        receiver_socket,
        payload
    )

    logging.info(
        f"{payload['sender']} -> {receiver}"
    )

# ==========================
# CLIENT THREAD
# ==========================

def handle_client(client, address):

    username = None

    print(
        f"[CONNECTED] {address}"
    )

    while True:

        try:

            raw = client.recv(
                65536
            )

            if not raw:
                break

            payload = json.loads(
                raw.decode()
            )

            msg_type = payload.get(
                "type"
            )

            # ======================
            # REGISTER
            # ======================

            if msg_type == "register":

                response = register_user(
                    payload["username"],
                    payload["password"],
                    payload["public_key"]
                )

                send_json(
                    client,
                    response
                )

            # ======================
            # LOGIN
            # ======================

            elif msg_type == "login":

                response = login_user(
                    payload["username"],
                    payload["password"]
                )

                send_json(
                    client,
                    response
                )

                if response["success"]:

                    username = payload["username"]

                    online_users[
                        username
                    ] = client

                    logging.info(
                        f"{username} login"
                    )

                    broadcast_online_users()

            # ======================
            # PUBLIC KEY REQUEST
            # ======================

            elif msg_type == "get_public_key":

                response = get_public_key(
                    payload["username"]
                )

                send_json(
                    client,
                    response
                )

            # ======================
            # CHAT
            # ======================

            elif msg_type == "chat":

                forward_chat(
                    payload
                )

            # ======================
            # LOGOUT
            # ======================

            elif msg_type == "logout":

                break

        except Exception as e:

            print(
                f"Client Error: {e}"
            )

            break

    # ==========================
    # DISCONNECT
    # ==========================

    if username:

        if username in online_users:
            del online_users[username]

        logging.info(
            f"{username} disconnected"
        )

        broadcast_online_users()

    client.close()

# ==========================
# START SERVER
# ==========================

def start_server():

    server = socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    )

    server.bind(
        (HOST, PORT)
    )

    server.listen(20)

    print("=" * 50)
    print("SECURE CHAT SERVER")
    print("=" * 50)

    print(f"HOST : {HOST}")
    print(f"PORT : {PORT}")

    while True:

        client, addr = server.accept()

        thread = threading.Thread(
            target=handle_client,
            args=(client, addr)
        )

        thread.daemon = True
        thread.start()

# ==========================
# MAIN
# ==========================

if __name__ == "__main__":

    start_server()