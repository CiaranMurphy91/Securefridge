# SecureFridge

## Project Overview

SecureFridge is a cybersecurity application developed for the Security Fundamentals and Development module. It simulates secure supermarket refrigeration management using engineer authentication and digital signatures.

## Login Details

- **Username:** egineer02
- **Password:** Security
- **Private Key Passphrase:** Security

## Technologies Used

- Python
- CustomTkinter
- Cryptography
- RSA-2048
- SHA-256
- PBKDF2
- SQLite

## Application Features

- Secure engineer login.
- Password hashing and salting.
- Digital command signing and verification.
- Encrypted private key storage.
- Temperature safety validation.
- Command tampering detection.
- Command authorisation.
- Persistent replay attack prevention.
- Security audit logging.
- Secure logout.

## Assignment Objectives

SecureFridge addresses Use Case 9 — Secure Document Signing.

The application uses RSA digital signatures and SHA-256 hashing to protect electronic refrigeration commands. Digital signatures allow the controller to verify the authenticity and integrity of commands before execution.

Additional security measures prevent unauthorised, modified, expired and previously executed commands from being accepted.

## Testing

The application successfully passed 30 permanent automated regression tests and 2,748 cumulative development checks and tests, including repeated regression testing.

SecureFridge is an academic prototype that simulates refrigeration hardware.

Due to time restraints these tests where created by ai to ensure the project functions