"""
Run this ONCE from your terminal to create the very first Admin account.
After this, log in as that Admin in the app and use the Admin Panel
to add every other user (Admin or User) from inside the dashboard.

Usage (from your project folder, with venv activated):
    python create_admin.py
"""

import getpass
from auth import create_user

print("=== Create the first Admin account ===")
username = input("Admin username: ").strip()
email = input("Admin email: ").strip()
phone = input("Admin phone number: ").strip()
password = getpass.getpass("Admin password: ")
confirm = getpass.getpass("Confirm password: ")

if not all([username, email, phone, password]):
    print("All fields are required. Aborting.")
elif password != confirm:
    print("Passwords do not match. Aborting.")
elif len(password) < 6:
    print("Password should be at least 6 characters. Aborting.")
else:
    success, message = create_user(username, password, email, phone, "Admin")
    print(message)
