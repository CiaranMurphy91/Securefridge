# Manages RSA key generation, private key encryption
# digital signature creation and signature verification
from pathlib import Path
from getpass import getpass
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.exceptions import InvalidSignature
BASE_DIR = Path(__file__).resolve().parent.parent
KEY_DIR = BASE_DIR/"data"/"keys"
PRIVATE_KEY_PATH = KEY_DIR/"private_key.pem"
PUBLIC_KEY_PATH = KEY_DIR/"public_key.pem"
KEY_SIZE = 2048
PUBLIC_EXPONENT = 65537
#Generates a 2048-bit RSA key pair and stores the private key with passphrase encryption
def generate_key_pair(passphrase):
    if not passphrase:
        raise ValueError("A private key passsphrase is required")
    KEY_DIR.mkdir(parents=True,exist_ok=True)
    if PRIVATE_KEY_PATH.exists() or PUBLIC_KEY_PATH.exists():
        return False
    private_key = rsa.generate_private_key(
        public_exponent=PUBLIC_EXPONENT,
        key_size=KEY_SIZE
    )
    public_key= private_key.public_key()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            passphrase.encode("Utf-8")
        )
    )
    public_pem=public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    with PRIVATE_KEY_PATH.open("xb") as private_file:
        private_file.write(private_pem)
    with PUBLIC_KEY_PATH.open("xb") as public_file:
        public_file.write(public_pem)
    return True
#Loads the RSA private key using the supplied passphrase if required.
def load_private_key(passphrase= None):
    password=None
    if passphrase is not None:
        password=passphrase.encode("utf-8")
    with PRIVATE_KEY_PATH.open("rb") as private_file:
        private_key = serialization.load_pem_private_key(
            private_file.read(),
            password=password
        )
    if not isinstance(private_key, rsa.RSAPrivateKey):
            raise ValueError("Invalid RSA private key.")
    return private_key
#Loads and validates the rsa public key from its stored PEM file.
def load_public_key():
    with PUBLIC_KEY_PATH.open("rb") as public_file:
        public_key = serialization.load_pem_public_key(
            public_file.read(),
        )
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise ValueError("Invalid RSA public key.")
    return public_key
#Checks that the stored public and private keys belong to the same RSA key pair
def validate_key_pair(passphrase = None):
    private_key = load_private_key(passphrase)
    public_key = load_public_key()
    derived_public_key=private_key.public_key()
    return(
        derived_public_key.public_numbers()
        ==public_key.public_numbers()
    )
#Encrypts an existing unencrypted private key and validates it before replacng the original.
def encrypt_existing_private_key(passphrase):
    if not passphrase:
        raise ValueError("A private key passphrase is required.")
    private_key = load_private_key()
    public_key = load_public_key()
    if private_key.public_key().public_numbers() != public_key.public_numbers():
        raise ValueError("RSA ley pair does not match.")
    encrypted_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            passphrase.encode("utf-8")
        )
    )
    temporary_path=PRIVATE_KEY_PATH.with_suffix(".tmp")
    with temporary_path.open("xb") as temporary_files:
        temporary_files.write(encrypted_pem)
    try:
        verified_key = serialization.load_pem_private_key(
            temporary_path.read_bytes(),
            password=passphrase.encode("utf-8")
        )
        if verified_key.public_key().public_numbers() != public_key.public_numbers():
            raise ValueError("Encrypted key validation failed.")
        temporary_path.replace(PRIVATE_KEY_PATH)
    finally:
        temporary_path.unlink(missing_ok=True)
    return True
#Creates a digital signature using the RSA private key with PSS padding and SHA-256
def sign_message(message, passphrase):
    if not isinstance(message, str):
        raise TypeError("Message must be a string.")
    if not message.strip():
        raise ValueError("Message cannot be empty.")
    private_key=load_private_key(passphrase)
    message_bytes = message.encode("utf-8")
    signature=private_key.sign(
        message_bytes,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    return signature
#Uses the RSA public key to verify the suthenticity and integrity of a signed message.
def verify_message(message, signature):
    if not isinstance(message, str):
        raise TypeError("Message must be a string.")
    if not message.strip():
        raise ValueError("Message cannot be empty")
    if not isinstance(signature, bytes):
        raise TypeError("Signature must be bytes.")
    if not signature:
        raise ValueError("sognature cannot be empty")
    public_key = load_public_key()
    message_bytes = message.encode("utf-8")
    try:
        public_key.verify(
            signature,
            message_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except InvalidSignature:
        return False