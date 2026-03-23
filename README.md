# 🔐 Password Authentication System

## Assignment Details
- **Date:** 07-02-2026
- **Topic:** Strong Password Authentication using Python

## Description
A comprehensive password authentication system that includes:
- **Password Strength Validator** — Checks length, uppercase, lowercase, digits, special characters, common passwords, and sequential/repeated characters
- **Secure Password Hashing** — Uses SHA-256 with random salt
- **User Management** — Register, login, change password with account lockout after 3 failed attempts
- **Password Scoring** — 0-5 score with strength labels (Very Weak → Very Strong)

## Features
- ✅ Multi-criteria password validation
- ✅ Salt-based password hashing (SHA-256)
- ✅ Account lockout after 3 failed login attempts
- ✅ Password change functionality
- ✅ JSON-based user storage
- ✅ Interactive CLI menu

## How to Run
```bash
python password_authentication.py
```

## Requirements
- Python 3.6+
- No external dependencies (uses only built-in libraries)
