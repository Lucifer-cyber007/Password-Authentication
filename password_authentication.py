"""
Password Authentication System
Assignment Date: 07-02-2026
Description: A strong password authentication system with validation,
hashing, and user management capabilities.
"""

import re
import hashlib
import secrets
import json
import os
from datetime import datetime


# ========================== PASSWORD VALIDATOR ==========================

class PasswordValidator:
    """Validates password strength based on multiple criteria."""

    def __init__(self, min_length=8, max_length=64):
        self.min_length = min_length
        self.max_length = max_length
        self.common_passwords = [
            "password", "123456", "12345678", "qwerty", "abc123",
            "monkey", "master", "dragon", "111111", "baseball",
            "iloveyou", "trustno1", "sunshine", "letmein", "welcome",
            "admin", "password1", "1234567890", "superman", "hello"
        ]

    def validate(self, password):
        """
        Validates a password and returns a dictionary with:
        - is_valid: bool
        - score: int (0-5)
        - feedback: list of suggestions
        """
        feedback = []
        score = 0

        # Check length
        if len(password) < self.min_length:
            feedback.append(f"❌ Password must be at least {self.min_length} characters long.")
        elif len(password) >= 12:
            score += 2
        else:
            score += 1

        if len(password) > self.max_length:
            feedback.append(f"❌ Password must be at most {self.max_length} characters long.")

        # Check for uppercase letters
        if re.search(r'[A-Z]', password):
            score += 1
        else:
            feedback.append("❌ Add at least one uppercase letter (A-Z).")

        # Check for lowercase letters
        if re.search(r'[a-z]', password):
            score += 1
        else:
            feedback.append("❌ Add at least one lowercase letter (a-z).")

        # Check for digits
        if re.search(r'\d', password):
            score += 1
        else:
            feedback.append("❌ Add at least one digit (0-9).")

        # Check for special characters
        if re.search(r'[!@#$%^&*(),.?":{}|<>_\-+=\[\]\\;\'`~]', password):
            score += 1
        else:
            feedback.append("❌ Add at least one special character (!@#$%^&* etc.).")

        # Check for common passwords
        if password.lower() in self.common_passwords:
            feedback.append("❌ This is a commonly used password. Choose something unique!")
            score = max(0, score - 2)

        # Check for repeated characters
        if re.search(r'(.)\1{2,}', password):
            feedback.append("⚠️ Avoid repeating the same character more than twice.")
            score = max(0, score - 1)

        # Check for sequential characters
        sequences = ['abcdefghijklmnopqrstuvwxyz', '0123456789', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm']
        for seq in sequences:
            for i in range(len(seq) - 2):
                if seq[i:i+3] in password.lower():
                    feedback.append("⚠️ Avoid sequential characters (abc, 123, qwerty, etc.).")
                    score = max(0, score - 1)
                    break
            else:
                continue
            break

        # Determine strength label
        if score <= 1:
            strength = "🔴 Very Weak"
        elif score == 2:
            strength = "🟠 Weak"
        elif score == 3:
            strength = "🟡 Medium"
        elif score == 4:
            strength = "🟢 Strong"
        else:
            strength = "💪 Very Strong"

        is_valid = score >= 3 and len(feedback) == 0

        if not feedback:
            feedback.append("✅ Password meets all requirements!")

        return {
            "is_valid": is_valid,
            "score": min(score, 5),
            "strength": strength,
            "feedback": feedback
        }


# ========================== PASSWORD HASHER ==========================

class PasswordHasher:
    """Handles secure password hashing using SHA-256 with salt."""

    @staticmethod
    def generate_salt(length=32):
        """Generate a random salt."""
        return secrets.token_hex(length)

    @staticmethod
    def hash_password(password, salt=None):
        """Hash a password with a salt using SHA-256."""
        if salt is None:
            salt = PasswordHasher.generate_salt()
        salted_password = salt + password
        hashed = hashlib.sha256(salted_password.encode()).hexdigest()
        return hashed, salt

    @staticmethod
    def verify_password(password, stored_hash, salt):
        """Verify a password against a stored hash."""
        hashed, _ = PasswordHasher.hash_password(password, salt)
        return hashed == stored_hash


# ========================== USER MANAGER ==========================

class UserManager:
    """Manages user accounts with secure password storage."""

    def __init__(self, storage_file="users.json"):
        self.storage_file = storage_file
        self.users = self._load_users()
        self.validator = PasswordValidator()
        self.hasher = PasswordHasher()

    def _load_users(self):
        """Load users from JSON file."""
        if os.path.exists(self.storage_file):
            with open(self.storage_file, 'r') as f:
                return json.load(f)
        return {}

    def _save_users(self):
        """Save users to JSON file."""
        with open(self.storage_file, 'w') as f:
            json.dump(self.users, f, indent=4)

    def register(self, username, password):
        """Register a new user."""
        if not username or len(username.strip()) < 3:
            return {"success": False, "message": "Username must be at least 3 characters."}

        if username in self.users:
            return {"success": False, "message": "Username already exists!"}

        # Validate password
        validation = self.validator.validate(password)
        if not validation["is_valid"]:
            return {
                "success": False,
                "message": "Password does not meet requirements.",
                "details": validation
            }

        # Hash and store
        hashed, salt = self.hasher.hash_password(password)
        self.users[username] = {
            "password_hash": hashed,
            "salt": salt,
            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "login_attempts": 0,
            "locked": False
        }
        self._save_users()
        return {"success": True, "message": f"User '{username}' registered successfully! ✅"}

    def login(self, username, password):
        """Authenticate a user."""
        if username not in self.users:
            return {"success": False, "message": "Invalid username or password."}

        user = self.users[username]

        # Check if account is locked
        if user.get("locked", False):
            return {"success": False, "message": "Account is locked due to too many failed attempts. 🔒"}

        # Verify password
        if self.hasher.verify_password(password, user["password_hash"], user["salt"]):
            user["login_attempts"] = 0
            self._save_users()
            return {"success": True, "message": f"Welcome back, {username}! 🎉"}
        else:
            user["login_attempts"] = user.get("login_attempts", 0) + 1
            if user["login_attempts"] >= 3:
                user["locked"] = True
                self._save_users()
                return {"success": False, "message": "Too many failed attempts. Account locked! 🔒"}
            remaining = 3 - user["login_attempts"]
            self._save_users()
            return {"success": False, "message": f"Invalid password. {remaining} attempt(s) remaining."}

    def change_password(self, username, old_password, new_password):
        """Change a user's password."""
        if username not in self.users:
            return {"success": False, "message": "User not found."}

        user = self.users[username]
        if not self.hasher.verify_password(old_password, user["password_hash"], user["salt"]):
            return {"success": False, "message": "Current password is incorrect."}

        validation = self.validator.validate(new_password)
        if not validation["is_valid"]:
            return {
                "success": False,
                "message": "New password does not meet requirements.",
                "details": validation
            }

        hashed, salt = self.hasher.hash_password(new_password)
        user["password_hash"] = hashed
        user["salt"] = salt
        self._save_users()
        return {"success": True, "message": "Password changed successfully! ✅"}


# ========================== MAIN APPLICATION ==========================

def display_banner():
    """Display application banner."""
    print("=" * 55)
    print("  🔐  STRONG PASSWORD AUTHENTICATION SYSTEM  🔐")
    print("=" * 55)


def check_password_strength():
    """Standalone password strength checker."""
    validator = PasswordValidator()
    print("\n--- Password Strength Checker ---")
    password = input("Enter a password to check: ")
    result = validator.validate(password)

    print(f"\nStrength: {result['strength']} (Score: {result['score']}/5)")
    print("Feedback:")
    for fb in result["feedback"]:
        print(f"  {fb}")


def main():
    """Main application loop."""
    display_banner()
    manager = UserManager()

    while True:
        print("\n" + "-" * 40)
        print("  MENU")
        print("-" * 40)
        print("  1. Register New User")
        print("  2. Login")
        print("  3. Change Password")
        print("  4. Check Password Strength")
        print("  5. Exit")
        print("-" * 40)

        choice = input("  Select an option (1-5): ").strip()

        if choice == "1":
            print("\n--- User Registration ---")
            username = input("Choose a username: ").strip()
            password = input("Choose a password: ").strip()

            # Show strength before registering
            result = manager.validator.validate(password)
            print(f"\nPassword Strength: {result['strength']}")
            for fb in result["feedback"]:
                print(f"  {fb}")

            if not result["is_valid"]:
                print("\n⚠️ Password does not meet minimum requirements. Try again.")
                continue

            reg_result = manager.register(username, password)
            print(f"\n{reg_result['message']}")

        elif choice == "2":
            print("\n--- User Login ---")
            username = input("Username: ").strip()
            password = input("Password: ").strip()
            login_result = manager.login(username, password)
            print(f"\n{login_result['message']}")

        elif choice == "3":
            print("\n--- Change Password ---")
            username = input("Username: ").strip()
            old_pass = input("Current password: ").strip()
            new_pass = input("New password: ").strip()
            change_result = manager.change_password(username, old_pass, new_pass)
            print(f"\n{change_result['message']}")
            if "details" in change_result:
                for fb in change_result["details"]["feedback"]:
                    print(f"  {fb}")

        elif choice == "4":
            check_password_strength()

        elif choice == "5":
            print("\n👋 Goodbye! Stay secure!")
            break

        else:
            print("\n⚠️ Invalid option. Please select 1-5.")


if __name__ == "__main__":
    main()
