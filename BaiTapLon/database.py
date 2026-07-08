import sqlite3
import hashlib
import secrets
import os

DB_NAME = "secure_chat.db"


class Database:

    def __init__(self):
        self.conn = sqlite3.connect(DB_NAME, check_same_thread=False)
        self.cursor = self.conn.cursor()
        self.create_tables()

    def create_tables(self):

        self.cursor.execute("""
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password_hash TEXT,
            salt TEXT,
            public_key TEXT
        )
        """)

        self.cursor.execute("""
        CREATE TABLE IF NOT EXISTS messages(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender TEXT,
            receiver TEXT,
            message_id TEXT,
            session_id TEXT,
            sequence_number INTEGER,
            timestamp TEXT
        )
        """)

        self.conn.commit()

    # ==========================
    # HASH PASSWORD
    # ==========================

    def hash_password(self, password, salt):

        password_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode(),
            salt.encode(),
            100000
        )

        return password_hash.hex()

    # ==========================
    # REGISTER
    # ==========================

    def register_user(self, username, password, public_key):

        self.cursor.execute(
            "SELECT * FROM users WHERE username=?",
            (username,)
        )

        if self.cursor.fetchone():
            return False, "Username already exists"

        salt = secrets.token_hex(16)

        password_hash = self.hash_password(
            password,
            salt
        )

        self.cursor.execute("""
        INSERT INTO users(
            username,
            password_hash,
            salt,
            public_key
        )
        VALUES(?,?,?,?)
        """, (
            username,
            password_hash,
            salt,
            public_key
        ))

        self.conn.commit()

        return True, "Register success"

    # ==========================
    # LOGIN
    # ==========================

    def login_user(self, username, password):

        self.cursor.execute(
            "SELECT password_hash,salt FROM users WHERE username=?",
            (username,)
        )

        row = self.cursor.fetchone()

        if not row:
            return False

        db_hash = row[0]
        salt = row[1]

        password_hash = self.hash_password(
            password,
            salt
        )

        return password_hash == db_hash

    # ==========================
    # GET PUBLIC KEY
    # ==========================

    def get_public_key(self, username):

        self.cursor.execute(
            "SELECT public_key FROM users WHERE username=?",
            (username,)
        )

        row = self.cursor.fetchone()

        if row:
            return row[0]

        return None

    # ==========================
    # SAVE MESSAGE
    # ==========================

    def save_message(
            self,
            sender,
            receiver,
            message_id,
            session_id,
            sequence_number,
            timestamp):

        self.cursor.execute("""
        INSERT INTO messages(
            sender,
            receiver,
            message_id,
            session_id,
            sequence_number,
            timestamp
        )
        VALUES(?,?,?,?,?,?)
        """, (
            sender,
            receiver,
            message_id,
            session_id,
            sequence_number,
            timestamp
        ))

        self.conn.commit()

    # ==========================
    # CHECK REPLAY
    # ==========================

    def is_replay(self, message_id):

        self.cursor.execute(
            "SELECT * FROM messages WHERE message_id=?",
            (message_id,)
        )

        return self.cursor.fetchone() is not None

    # ==========================
    # CLOSE
    # ==========================

    def close(self):
        self.conn.close()


if __name__ == "__main__":

    db = Database()

    print("Database initialized")