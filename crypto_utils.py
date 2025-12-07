from cryptography.fernet import Fernet
import os

class CryptoManager:
    def __init__(self, key=None):
        # key should be urlsafe base64-encoded 32-bytes
        self.key = key.encode() if key and isinstance(key, str) else key
        if self.key:
            self.fernet = Fernet(self.key)
        else:
            self.fernet = None

    def encrypt_file_to_bytes(self, path):
        if not self.fernet:
            raise RuntimeError('Encryption key not set (FERNET_KEY).')
        with open(path, 'rb') as f:
            data = f.read()
        return self.fernet.encrypt(data)

    def decrypt_bytes_to_file(self, data_bytes, dest_path):
        if not self.fernet:
            raise RuntimeError('Encryption key not set (FERNET_KEY).')
        dec = self.fernet.decrypt(data_bytes)
        # ensure parent dir exists
        os.makedirs(os.path.dirname(dest_path) or '.', exist_ok=True)
        with open(dest_path, 'wb') as f:
            f.write(dec)
