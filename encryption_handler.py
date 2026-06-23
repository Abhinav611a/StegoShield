from Cryptodome.Cipher import AES
from Cryptodome.Hash import SHA256
from Cryptodome.Protocol.KDF import PBKDF2
from Cryptodome.Random import get_random_bytes
from Cryptodome.Util.Padding import pad, unpad
import base64

# Configuration
PBKDF2_ITERATIONS = 100_000
SALT_SIZE = 16  # 128-bit salt

def get_key_from_password(password, salt):
    """
    Derives a strong AES key from a password using PBKDF2 and SHA256.
    Returns a 32-byte key.
    """
    return PBKDF2(password.encode(), salt, dkLen=32, count=PBKDF2_ITERATIONS, hmac_hash_module=SHA256)

def encrypt_message(message, password):
    """
    Encrypts a message with AES-EAX using a password.
    Returns base64 encoded string containing: salt + nonce + tag + ciphertext
    """
    try:
        salt = get_random_bytes(SALT_SIZE)
        key = get_key_from_password(password, salt)

        cipher = AES.new(key, AES.MODE_EAX)
        ciphertext, tag = cipher.encrypt_and_digest(pad(message.encode('utf-8'), AES.block_size))

        # Format: salt + nonce + tag + ciphertext
        encrypted_data = salt + cipher.nonce + tag + ciphertext
        return base64.b64encode(encrypted_data).decode('utf-8')

    except Exception as e:
        print(f"❌ Encryption failed: {e}")
        return None

def decrypt_message(encrypted_data, password):
    """
    Decrypts a message using AES-EAX and the password.
    Expects base64 encoded string with: salt + nonce + tag + ciphertext
    """
    try:
        raw_bytes = base64.b64decode(encrypted_data.encode('utf-8'))
        salt = raw_bytes[:SALT_SIZE]
        nonce = raw_bytes[SALT_SIZE:SALT_SIZE+16]
        tag = raw_bytes[SALT_SIZE+16:SALT_SIZE+32]
        ciphertext = raw_bytes[SALT_SIZE+32:]

        key = get_key_from_password(password, salt)
        cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
        decrypted = unpad(cipher.decrypt_and_verify(ciphertext, tag), AES.block_size)
        return decrypted.decode('utf-8')

    except Exception as e:
        print(f"❌ Decryption failed. Wrong password or corrupted data: {e}")
        return None
