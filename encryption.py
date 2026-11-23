import os
from cryptography.fernet import Fernet
from dotenv import load_dotenv

load_dotenv()

# Ключ симметричного шифрования (AES-128-CBC + HMAC-SHA256)
ENCRYPTION_KEY = os.getenv('ENCRYPTION_KEY')
if not ENCRYPTION_KEY:
    ENCRYPTION_KEY = Fernet.generate_key().decode()

fernet = Fernet(ENCRYPTION_KEY.encode() if isinstance(ENCRYPTION_KEY, str) else ENCRYPTION_KEY)


def encrypt_data(data: str) -> str:
    """Шифрует открытую строку в Base64-криптограмму Fernet."""
    if data is not None and str(data).strip() != '':
        return fernet.encrypt(str(data).encode('utf-8')).decode('utf-8')
    return None


def decrypt_data(data: str) -> str:
    """Расшифровывает Base64-криптограмму обратно в открытый текст."""
    if data is not None and str(data).strip() != '':
        try:
            return fernet.decrypt(str(data).encode('utf-8')).decode('utf-8')
        except Exception:
            return "[Ошибка расшифрования]"
    return None
