import os
from datetime import timedelta
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


class Config:
    SECRET_KEY = os.getenv('SECRET_KEY', 'default-kids-center-secret-key-2026')
    BASE_DIR = BASE_DIR

    # Подключение строго к PostgreSQL
    SQLALCHEMY_DATABASE_URI = os.getenv(
        'DATABASE_URL',
        'postgresql://kids_user:kids_password@localhost:5432/kids_center_db'
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Сессионный токен на 5 минут контролируется в БД (UserSession), cookie не сгорает преждевременно
    PERMANENT_SESSION_LIFETIME = timedelta(hours=24)
    SESSION_COOKIE_HTTPONLY = True      # Защита cookie от чтения JavaScript (Anti-XSS)
    SESSION_COOKIE_SECURE = False       # True в production при HTTPS
    SESSION_COOKIE_SAMESITE = 'Lax'     # Защита от межсайтовой передачи (Anti-CSRF)

    # Защищенное изолированное хранилище загружаемых медиафайлов (фото детей и поделок)
    UPLOAD_FOLDER = os.path.join(BASE_DIR, 'uploads')
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16 MB
