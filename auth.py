import os
import bcrypt
from pymongo import MongoClient

# Uses the same MONGO_URI pattern as your existing db.py.
# Adjust the database name below if your db.py uses a different one.
MONGO_URI = os.environ.get("MONGO_URI", "mongodb://localhost:27017")
client = MongoClient(MONGO_URI)
db = client["log_analysis"]
users_collection = db["users"]


def hash_password(plain_password: str) -> bytes:
    """Hash a plain-text password for secure storage."""
    return bcrypt.hashpw(plain_password.encode("utf-8"), bcrypt.gensalt())


def verify_password(plain_password: str, hashed_password) -> bool:
    """Check a plain-text password against a stored bcrypt hash."""
    if isinstance(hashed_password, str):
        hashed_password = hashed_password.encode("utf-8")
    return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password)


def username_exists(username: str) -> bool:
    return users_collection.find_one({"username": username}) is not None


def email_exists(email: str) -> bool:
    return users_collection.find_one({"email": email}) is not None


def create_user(username: str, password: str, email: str, phone: str, role: str):
    """
    Register a new user. Returns (success: bool, message: str).
    """
    username = username.strip()
    email = email.strip().lower()

    if username_exists(username):
        return False, "That username is already taken."
    if email_exists(email):
        return False, "That email is already registered."

    hashed = hash_password(password)
    users_collection.insert_one(
        {
            "username": username,
            "password": hashed,
            "email": email,
            "phone": phone.strip(),
            "role": role,
        }
    )
    return True, "Account created successfully."


def authenticate_user(username: str, password: str):
    """
    Check login credentials. Returns (success: bool, role: str or None, message: str).
    """
    user = users_collection.find_one({"username": username.strip()})
    if not user:
        return False, None, "Username not found."
    if not verify_password(password, user["password"]):
        return False, None, "Incorrect password."
    return True, user.get("role", "User"), "Login successful."


def get_all_users():
    """Return all registered users without exposing password hashes (for the admin panel)."""
    return list(users_collection.find({}, {"password": 0}))
