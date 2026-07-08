# auth_protocol.py

from database import Database

db = Database()

# ==========================
# REGISTER
# ==========================

def register_user(
    username,
    password,
    public_key
):

    try:

        success, message = db.register_user(
            username,
            password,
            public_key
        )

        return {

            "type": "register_response",

            "success": success,

            "message": message
        }

    except Exception as e:

        return {

            "type": "register_response",

            "success": False,

            "message": str(e)
        }

# ==========================
# LOGIN
# ==========================

def login_user(
    username,
    password
):

    try:

        success = db.login_user(
            username,
            password
        )

        return {

            "type": "login_response",

            "success": success
        }

    except Exception as e:

        return {

            "type": "login_response",

            "success": False,

            "message": str(e)
        }

# ==========================
# GET PUBLIC KEY
# ==========================

def get_public_key(
    username
):

    try:

        public_key = db.get_public_key(
            username
        )

        if public_key:

            return {

                "type": "public_key_response",

                "success": True,

                "username": username,

                "public_key": public_key
            }

        return {

            "type": "public_key_response",

            "success": False,

            "message": "User not found"
        }

    except Exception as e:

        return {

            "type": "public_key_response",

            "success": False,

            "message": str(e)
        }