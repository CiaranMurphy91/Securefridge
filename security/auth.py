#Handles secure password hashing and verification using
#PBKDF2-HMAC-SHA256 with randomly generated salts
import os
import hashlib
import hmac
ITERATIONS = 600000
SALT_LENGTH = 16
HASH_LENGTH = 32
#Generates a random salt and hashes the supplied password using PBKDF2
def hash_password(password):
    salt = os.urandom(SALT_LENGTH)
    password_hash = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode('utf-8'),
        salt,
        ITERATIONS,
        dklen=HASH_LENGTH
    )
    return salt, password_hash
# Verifies a password by securely comparing its calculated hash with the stored hash
def verify_password(password,salt,stored_hash, iterations=ITERATIONS):
    calculated_hash = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode('utf-8'),
        salt,
        iterations,
        dklen=HASH_LENGTH
    )
    return hmac.compare_digest(calculated_hash, stored_hash)