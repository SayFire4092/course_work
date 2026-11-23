from datetime import datetime, timezone
from extensions import db
from werkzeug.security import generate_password_hash, check_password_hash
from flask_login import UserMixin
from encryption import encrypt_data, decrypt_data


def utc_now():
    """Возвращает текущую дату и время UTC без привязки к таймзоне для совместимости с БД."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(UserMixin, db.Model):
    """
    Модель учетной записи пользователя.
    Роли (RBAC):
    - 'parent': клиент (родитель, запись детей, покупка абонементов, галерея)
    - 'teacher': сотрудник (преподаватель/воспитатель кружка, отметка посещений, поделки)
    - 'admin': администратор центра (управление кружками, пользователями, отзыв сессий)
    - 'owner': руководитель (супер-администратор с неограниченными правами)
    """
    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), nullable=False, default='parent')

    # Конфиденциальные персональные данные (152-ФЗ) хранятся строго в зашифрованном виде (Fernet)
    _phone = db.Column('phone', db.String(256))
    _full_name = db.Column('full_name', db.String(256))
    _emergency_phone = db.Column('emergency_phone', db.String(256))

    created_at = db.Column(db.DateTime, default=utc_now)

    # ── Прозрачные свойства шифрования (Transparent Property Encryption) ──
    @property
    def phone(self):
        return decrypt_data(self._phone)

    @phone.setter
    def phone(self, value):
        self._phone = encrypt_data(value)

    @property
    def full_name(self):
        val = decrypt_data(self._full_name)
        return val if val else self.email.split('@')[0]

    @full_name.setter
    def full_name(self, value):
        self._full_name = encrypt_data(value)

    @property
    def emergency_phone(self):
        return decrypt_data(self._emergency_phone)

    @emergency_phone.setter
    def emergency_phone(self, value):
        self._emergency_phone = encrypt_data(value)

    @property
    def masked_phone(self):
        """Обезличивание контактов родителей для защиты от утечек в общем интерфейсе."""
        p = self.phone
        if not p or len(p) < 7:
            return "+7 (***) ***-**-**"
        digits = [c for c in p if c.isdigit()]
        if len(digits) >= 10:
            last2 = "".join(digits[-2:])
            return f"+7 ({''.join(digits[1:4])}) ***-**-{last2}"
        return "+7 (***) ***-**-" + p[-2:]

    def set_password(self, password):
        """Хеширование пароля алгоритмом PBKDF2-HMAC-SHA256 с солью."""
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    @property
    def is_admin(self):
        return self.role in ('admin', 'owner')

    @property
    def is_owner(self):
        return self.role == 'owner'

    # ── Иерархическая матрица управления учетными записями ──
    def can_manage_user(self, target_user):
        """
        Проверка прав на смену пароля и редактирование:
        - Овнер может менять пароль кому угодно (себе, админам, педагогам, родителям).
        - Админ может менять пароль себе и клиентам/сотрудникам (parent, teacher),
          но НЕ может менять пароли других админов и овнера.
        """
        if self.role == 'owner':
            return True
        if self.role == 'admin':
            if target_user.id == self.id:
                return True
            return target_user.role not in ('admin', 'owner')
        return False

    def can_delete_user(self, target_user):
        """
        Проверка прав на удаление пользователя:
        - Овнер может удалять любых пользователей (кроме самого себя).
        - Админ может удалять только родителей и педагогов, но не админов и не овнера.
        """
        if self.role == 'owner':
            return target_user.id != self.id
        if self.role == 'admin':
            if target_user.id == self.id:
                return False
            return target_user.role not in ('admin', 'owner')
        return False

    def can_logout_user(self, target_user):
        """
        Проверка прав на принудительный отзыв сессии:
        - Овнер может разлогинить любого пользователя (включая админов и себя).
        - Админ может разлогинить себя, родителей и педагогов, но не других админов и не овнера.
        """
        if self.role == 'owner':
            return True
        if self.role == 'admin':
            if target_user.id == self.id:
                return True
            return target_user.role not in ('admin', 'owner')
        return False


class TeacherProfile(db.Model):
    """Профиль преподавателя / воспитателя детского центра."""
    __tablename__ = 'teacher_profiles'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), unique=True, nullable=False)
    specialization = db.Column(db.String(120), nullable=False)
    experience_years = db.Column(db.Integer, default=3)
    bio = db.Column(db.Text)

    user = db.relationship('User', backref=db.backref('teacher_profile', uselist=False))


class Child(db.Model):
    """
    Профиль ребенка.
    Фотографии ребенка изолированы от публичной статики и выдаются только через
    защищенный контроллер с авторизацией (Anti-IDOR).
    """
    __tablename__ = 'children'

    id = db.Column(db.Integer, primary_key=True)
    parent_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    first_name = db.Column(db.String(64), nullable=False)
    birth_date = db.Column(db.Date, nullable=False)
    notes = db.Column(db.Text)  # особенности здоровья, аллергии, таланты
    photo_filename = db.Column(db.String(256), default=None)  # имя файла в uploads/children_photos/
    created_at = db.Column(db.DateTime, default=utc_now)

    parent = db.relationship('User', backref=db.backref('children', cascade='all, delete-orphan', lazy='dynamic'))


class Club(db.Model):
    """Кружок / творческая секция развивающего центра."""
    __tablename__ = 'clubs'

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    category = db.Column(db.String(64), default='Творчество')  # Робототехника, ИЗО, Музыка, Шахматы, Подготовка к школе
    description = db.Column(db.Text, nullable=False)
    age_range = db.Column(db.String(32), default='5-8 лет')
    price_per_lesson = db.Column(db.Float, nullable=False, default=700.0)
    teacher_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    schedule_info = db.Column(db.String(120), default='Пн, Ср 16:00')
    max_capacity = db.Column(db.Integer, default=10)
    created_at = db.Column(db.DateTime, default=utc_now)

    teacher = db.relationship('User', foreign_keys=[teacher_id], backref='taught_clubs')


class Subscription(db.Model):
    """Абонемент на посещение кружков ребенком."""
    __tablename__ = 'subscriptions'

    id = db.Column(db.Integer, primary_key=True)
    parent_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    child_id = db.Column(db.Integer, db.ForeignKey('children.id', ondelete='CASCADE'), nullable=False, index=True)
    club_id = db.Column(db.Integer, db.ForeignKey('clubs.id', ondelete='CASCADE'), nullable=False, index=True)
    total_lessons = db.Column(db.Integer, default=8, nullable=False)
    remaining_lessons = db.Column(db.Integer, default=8, nullable=False)
    price = db.Column(db.Float, nullable=False)
    purchased_at = db.Column(db.DateTime, default=utc_now, nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False)
    is_active = db.Column(db.Boolean, default=True, nullable=False)

    parent = db.relationship('User', backref=db.backref('subscriptions', cascade='all, delete-orphan'))
    child = db.relationship('Child', backref=db.backref('subscriptions', cascade='all, delete-orphan'))
    club = db.relationship('Club', backref='subscriptions')


class Enrollment(db.Model):
    """
    Запись на конкретное занятие кружка / журнал посещаемости.
    Основная таблица для хранения исторического массива 5000+ записей строго за 2026 год.
    """
    __tablename__ = 'enrollments'

    id = db.Column(db.Integer, primary_key=True)
    club_id = db.Column(db.Integer, db.ForeignKey('clubs.id', ondelete='CASCADE'), nullable=False, index=True)
    child_id = db.Column(db.Integer, db.ForeignKey('children.id', ondelete='CASCADE'), nullable=False, index=True)
    subscription_id = db.Column(db.Integer, db.ForeignKey('subscriptions.id', ondelete='SET NULL'), nullable=True)
    lesson_date = db.Column(db.DateTime, nullable=False, index=True)
    status = db.Column(db.String(20), default='scheduled', nullable=False)  # scheduled / attended / cancelled / missed
    teacher_comment = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=utc_now)

    club = db.relationship('Club', backref=db.backref('enrollments', cascade='all, delete-orphan', lazy='dynamic'))
    child = db.relationship('Child', backref=db.backref('enrollments', cascade='all, delete-orphan', lazy='dynamic'))
    subscription = db.relationship('Subscription', backref='enrollments')


class Craft(db.Model):
    """
    Поделка / рисунок / проект ребенка в галерее детского центра.
    Доступ к фото поделки ограничен:
    - Только родитель и педагог видят личные поделки.
    - В общую галерею попадает ТОЛЬКО при флаге is_public_consent=True с согласия родителя.
    """
    __tablename__ = 'crafts'

    id = db.Column(db.Integer, primary_key=True)
    child_id = db.Column(db.Integer, db.ForeignKey('children.id', ondelete='CASCADE'), nullable=False, index=True)
    club_id = db.Column(db.Integer, db.ForeignKey('clubs.id', ondelete='CASCADE'), nullable=False, index=True)
    title = db.Column(db.String(120), nullable=False)
    description = db.Column(db.Text)  # санитизируется bleach.clean()
    filename = db.Column(db.String(256), nullable=False)  # файл в uploads/crafts/
    is_public_consent = db.Column(db.Boolean, default=False, nullable=False)  # согласие на публикацию в галерее
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    child = db.relationship('Child', backref=db.backref('crafts', cascade='all, delete-orphan', lazy='dynamic'))
    club = db.relationship('Club', backref='crafts')


class Review(db.Model):
    """Отзывы родителей о кружках и педагогическом составе (Anti-XSS via bleach)."""
    __tablename__ = 'reviews'

    id = db.Column(db.Integer, primary_key=True)
    club_id = db.Column(db.Integer, db.ForeignKey('clubs.id', ondelete='CASCADE'), nullable=False, index=True)
    parent_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    rating = db.Column(db.Integer, nullable=False, default=5)
    comment = db.Column(db.Text, nullable=False)  # очищается через bleach.clean()
    created_at = db.Column(db.DateTime, default=utc_now)

    club = db.relationship('Club', backref=db.backref('reviews', cascade='all, delete-orphan', lazy='dynamic'))
    parent = db.relationship('User', backref='reviews')


class Payment(db.Model):
    """Платежная транзакция за абонемент (серверная защита от Price Tampering)."""
    __tablename__ = 'payments'

    id = db.Column(db.Integer, primary_key=True)
    subscription_id = db.Column(db.Integer, db.ForeignKey('subscriptions.id', ondelete='CASCADE'), nullable=False)
    payer_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    amount = db.Column(db.Float, nullable=False)
    status = db.Column(db.String(20), default='paid')
    # Номер платежной транзакции хранится зашифрованным
    _transaction_ref = db.Column('transaction_ref', db.String(512))
    created_at = db.Column(db.DateTime, default=utc_now)

    subscription = db.relationship('Subscription', backref=db.backref('payment', uselist=False))
    payer = db.relationship('User', backref='payments')

    @property
    def transaction_ref(self):
        return decrypt_data(self._transaction_ref)

    @transaction_ref.setter
    def transaction_ref(self, value):
        self._transaction_ref = encrypt_data(value)


class UserSession(db.Model):
    """
    Журнал активных пользовательских сессий с токенами на 5 минут (300 сек).
    Контролируется на уровне базы данных в перехватчике before_request.
    """
    __tablename__ = 'user_sessions'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    token = db.Column(db.String(128), unique=True, nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False, index=True)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    ip_address = db.Column(db.String(64))
    user_agent = db.Column(db.String(256))

    user = db.relationship('User', backref=db.backref('sessions', cascade='all, delete-orphan', lazy='dynamic'))

    def is_expired(self):
        return utc_now() > self.expires_at

    @property
    def remaining_seconds(self):
        rem = (self.expires_at - utc_now()).total_seconds()
        return max(0, int(rem))

    @property
    def remaining_str(self):
        if not self.is_active:
            return "Отозвана"
        rem = self.remaining_seconds
        if rem <= 0:
            return "Истекла"
        mins = int(rem // 60)
        secs = int(rem % 60)
        return f"{mins} мин {secs:02d} сек"


class AuditLog(db.Model):
    """
    Журнал аудита безопасности (152-ФЗ, доступ к фото детей, смены паролей, отзывы сессий).
    Фиксирует IP-адрес, User-Agent и характер выполненного действия.
    """
    __tablename__ = 'audit_logs'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='SET NULL'), nullable=True, index=True)
    action = db.Column(db.String(64), nullable=False, index=True)
    ip_address = db.Column(db.String(64))
    user_agent = db.Column(db.String(256))
    details = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False, index=True)

    user = db.relationship('User', backref='audit_logs')
