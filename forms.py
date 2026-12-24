import re
from flask_wtf import FlaskForm
from flask_wtf.file import FileField, FileAllowed
from wtforms import (
    StringField, PasswordField, SubmitField, TextAreaField,
    SelectField, FloatField, IntegerField, BooleanField, DateField
)
from wtforms.validators import (
    DataRequired, Email, Length, EqualTo, NumberRange, Optional, ValidationError
)

RESERVED_EMAIL_LOCALS = {
    'admin', 'administrator', 'owner', 'root', 'system',
    'moderator', 'guest', 'support', 'security',
}


def validate_email_address(form, field):
    """Запрет пробелов и email, где часть до @ состоит только из цифр или не содержит букв."""
    val = (field.data or '').strip().lower()
    if ' ' in val:
        raise ValidationError('Email не должен содержать пробелы.')
    if '@' not in val:
        return
    local = val.split('@', 1)[0]
    if local.isdigit():
        raise ValidationError('Email не может состоять только из цифр до символа «@».')
    if not re.search(r'[a-z]', local):
        raise ValidationError('Имя почтового ящика (до «@») должно содержать хотя бы одну букву.')


def validate_ru_full_name(form, field):
    """ФИО: без цифр, только кириллица/пробел/дефис, минимум фамилия и имя."""
    val = (field.data or '').strip()
    if re.search(r'\d', val):
        raise ValidationError('ФИО не может содержать цифры.')
    if not re.match(r'^[А-Яа-яЁё\s-]+$', val):
        raise ValidationError('ФИО должно быть заполнено на русском языке (кириллица, пробел, дефис).')
    if len(val.split()) < 2:
        raise ValidationError('Укажите как минимум фамилию и имя.')


def validate_child_name(form, field):
    """Имя ребёнка: без цифр, только кириллица, пробел или дефис."""
    val = (field.data or '').strip()
    if re.search(r'\d', val):
        raise ValidationError('Имя не может содержать цифры.')
    if not re.match(r'^[А-Яа-яЁё\s-]+$', val):
        raise ValidationError('Имя должно содержать только русские буквы, пробел или дефис.')


def validate_ru_phone(form, field):
    """Телефон: без букв, строго +7XXXXXXXXXX или 8XXXXXXXXXX (11 цифр)."""
    raw = (field.data or '').strip()
    if not raw:
        return
    if re.search(r'[A-Za-zА-Яа-яЁё]', raw):
        raise ValidationError('Телефон не должен содержать буквы.')
    cleaned = re.sub(r'[\s\-\(\)]', '', raw)
    if not re.match(r'^(\+7|8)\d{10}$', cleaned):
        raise ValidationError('Телефон должен быть в формате +7XXXXXXXXXX или 8XXXXXXXXXX (11 цифр).')
    field.data = '+7' + cleaned[-10:]


def validate_strong_password(form, field):
    """Сложность пароля: 8–64 символа, заглавная, строчная, цифра, без пробелов."""
    pwd = field.data or ''
    if len(pwd) < 8:
        raise ValidationError('Пароль должен содержать не менее 8 символов.')
    if len(pwd) > 64:
        raise ValidationError('Пароль должен содержать не более 64 символов.')
    if not re.search(r'[A-ZА-ЯЁ]', pwd):
        raise ValidationError('Пароль должен содержать хотя бы одну заглавную букву.')
    if not re.search(r'[a-zа-яё]', pwd):
        raise ValidationError('Пароль должен содержать хотя бы одну строчную букву.')
    if not re.search(r'\d', pwd):
        raise ValidationError('Пароль должен содержать хотя бы одну цифру.')
    if ' ' in pwd:
        raise ValidationError('Пароль не должен содержать пробелы.')


class LoginForm(FlaskForm):
    """Форма авторизации пользователей."""
    email = StringField('Email', validators=[DataRequired(message='Введите email.'), Email(message='Некорректный email.'), Length(max=120)])
    password = PasswordField('Пароль', validators=[DataRequired(message='Введите пароль.'), Length(max=128)])
    submit = SubmitField('Войти')


class RegisterForm(FlaskForm):
    """Форма регистрации нового родителя со строгой валидацией."""
    email = StringField('Email', validators=[DataRequired(message='Введите email.'), Email(message='Введите корректный адрес электронной почты.'), Length(max=120), validate_email_address])
    full_name = StringField('ФИО родителя / законного представителя', validators=[DataRequired(message='Введите ФИО.'), Length(min=5, max=120, message='ФИО должно содержать от 5 до 120 символов.'), validate_ru_full_name])
    phone = StringField('Контактный телефон', validators=[DataRequired(message='Введите номер телефона.'), validate_ru_phone])
    emergency_phone = StringField('Экстренный телефон (дополнительный)', validators=[Optional(), Length(max=30), validate_ru_phone])
    password = PasswordField('Пароль', validators=[DataRequired(message='Введите пароль.'), Length(min=8, max=64, message='Пароль должен содержать от 8 до 64 символов.'), validate_strong_password])
    confirm_password = PasswordField('Повторите пароль', validators=[DataRequired(message='Повторите пароль.'), EqualTo('password', message='Пароли должны совпадать.')])
    submit = SubmitField('Зарегистрироваться')

    def validate_email(self, field):
        val = (field.data or '').strip().lower()
        if '@' in val:
            local = val.split('@', 1)[0]
            if local in RESERVED_EMAIL_LOCALS:
                raise ValidationError('Это имя пользователя зарезервировано системой. Выберите другой email.')

    def validate_password(self, field):
        pwd = (field.data or '').lower()
        email_local = (self.email.data or '').strip().lower().split('@')[0]
        if email_local and len(email_local) >= 4 and email_local in pwd:
            raise ValidationError('Пароль не должен содержать часть вашего email.')


class ProfileEditForm(FlaskForm):
    """Форма редактирования персональных данных родителя в личном кабинете."""
    full_name = StringField('ФИО родителя', validators=[DataRequired(message='Введите ФИО.'), Length(min=5, max=120, message='ФИО должно содержать от 5 до 120 символов.'), validate_ru_full_name])
    phone = StringField('Основной телефон', validators=[DataRequired(message='Введите номер телефона.'), validate_ru_phone])
    emergency_phone = StringField('Экстренный телефон', validators=[Optional(), Length(max=30), validate_ru_phone])
    submit = SubmitField('Сохранить изменения')


class PasswordChangeForm(FlaskForm):
    """Форма смены собственного пароля."""
    current_password = PasswordField('Текущий пароль', validators=[DataRequired(message='Введите текущий пароль.'), Length(max=128)])
    new_password = PasswordField('Новый пароль', validators=[DataRequired(message='Введите новый пароль.'), Length(min=8, max=64, message='Пароль должен содержать от 8 до 64 символов.'), validate_strong_password])
    confirm_password = PasswordField('Подтвердите пароль', validators=[DataRequired(message='Повторите новый пароль.'), EqualTo('new_password', message='Пароли должны совпадать.')])
    submit = SubmitField('Обновить пароль')


class ChildForm(FlaskForm):
    """Форма добавления / редактирования ребенка."""
    first_name = StringField('Имя ребенка', validators=[DataRequired(message='Введите имя ребенка.'), Length(min=2, max=64), validate_child_name])
    birth_date = DateField('Дата рождения', validators=[DataRequired(message='Укажите дату рождения.')])
    notes = TextAreaField('Особенности здоровья, аллергии, увлечения', validators=[Optional(), Length(max=500)])
    photo = FileField('Фотография ребенка (хранится в защищенном хранилище)', validators=[
        FileAllowed(['jpg', 'jpeg', 'png', 'webp'], 'Разрешены только изображения JPG/PNG/WEBP!')
    ])
    submit = SubmitField('Сохранить ребенка')


class ClubForm(FlaskForm):
    """Форма управления кружком (для администратора)."""
    name = StringField('Название кружка', validators=[DataRequired(), Length(max=120)])
    category = SelectField('Направление', choices=[
        ('Робототехника', 'Робототехника и программирование'),
        ('Творчество', 'ИЗО, лепка и прикладное творчество'),
        ('Интеллект', 'Шахматы, логика и математика'),
        ('Раннее развитие', 'Раннее развитие и подготовка к школе'),
        ('Спорт', 'ЛФК и гимнастика для детей')
    ], validators=[DataRequired()])
    description = TextAreaField('Подробное описание кружка', validators=[DataRequired()])
    age_range = StringField('Возрастная группа (например: 5-8 лет)', validators=[DataRequired(), Length(max=32)])
    price_per_lesson = FloatField('Стоимость одного занятия (руб.)', validators=[DataRequired(), NumberRange(min=100.0, max=10000.0)])
    schedule_info = StringField('Расписание (например: Пн, Ср 16:00)', validators=[DataRequired(), Length(max=120)])
    max_capacity = IntegerField('Вместимость группы (детей)', validators=[DataRequired(), NumberRange(min=3, max=30)], default=10)
    teacher_id = SelectField('Назначенный преподаватель', coerce=int, validators=[Optional()])
    submit = SubmitField('Сохранить кружок')


class SubscriptionBuyForm(FlaskForm):
    """Форма покупки абонемента с защитой от Price Tampering."""
    child_id = SelectField('Ребенок', coerce=int, validators=[DataRequired()])
    club_id = SelectField('Кружок', coerce=int, validators=[DataRequired()])
    total_lessons = SelectField('Пакет занятий', choices=[
        (4, '4 занятия (мини)'),
        (8, '8 занятий (стандарт на месяц)'),
        (16, '16 занятий (интенсив на 2 месяца)')
    ], coerce=int, validators=[DataRequired()])
    expected_price = FloatField('Цена (скрытая сверка)', validators=[DataRequired()])
    submit = SubmitField('Перейти к безопасной оплате')


class BookingLessonForm(FlaskForm):
    """Форма записи ребенка на конкретное занятие кружка."""
    child_id = SelectField('Выберите ребенка', coerce=int, validators=[DataRequired()])
    club_id = SelectField('Выберите кружок', coerce=int, validators=[DataRequired()])
    subscription_id = SelectField('Использовать абонемент', coerce=int, validators=[Optional()])
    lesson_date = DateField('Дата занятия (строго 2026 год)', validators=[DataRequired()])
    time_slot = SelectField('Время занятия', choices=[
        ('10:00', '10:00 - 11:00'),
        ('12:00', '12:00 - 13:00'),
        ('15:00', '15:00 - 16:00'),
        ('16:30', '16:30 - 17:30'),
        ('18:00', '18:00 - 19:00')
    ], validators=[DataRequired()])
    submit = SubmitField('Записаться на занятие')


class CraftUploadForm(FlaskForm):
    """Форма загрузки поделки в галерею с контролем согласия на публикацию."""
    child_id = SelectField('Ребенок-автор', coerce=int, validators=[DataRequired()])
    club_id = SelectField('Кружок / мастерская', coerce=int, validators=[DataRequired()])
    title = StringField('Название поделки / проекта', validators=[DataRequired(), Length(min=2, max=120)])
    description = TextAreaField('Описание (материалы, замысел)', validators=[Optional(), Length(max=1000)])
    image = FileField('Фотография поделки', validators=[
        DataRequired(),
        FileAllowed(['jpg', 'jpeg', 'png', 'webp'], 'Только графические файлы (JPG, PNG, WEBP)!')
    ])
    is_public_consent = BooleanField('Разрешить отображение в общей открытой галерее центра')
    submit = SubmitField('Опубликовать поделку')


class ReviewForm(FlaskForm):
    """Форма отзыва о кружке (защита от Stored XSS через bleach)."""
    club_id = SelectField('Кружок', coerce=int, validators=[DataRequired()])
    rating = SelectField('Оценка (от 1 до 5)', choices=[(5, '⭐⭐⭐⭐⭐ Отлично'), (4, '⭐⭐⭐⭐ Хорошо'), (3, '⭐⭐⭐ Удовлетворительно'), (2, '⭐⭐ Плохо'), (1, '⭐ Ужасно')], coerce=int, validators=[DataRequired()])
    comment = TextAreaField('Ваш отзыв', validators=[DataRequired(), Length(min=5, max=1000)])
    submit = SubmitField('Оставить отзыв')


class AdminResetPasswordForm(FlaskForm):
    """Форма принудительного сброса пароля пользователя администратором."""
    new_password = PasswordField('Новый пароль', validators=[DataRequired(message='Введите новый пароль.'), Length(min=8, max=64, message='Пароль должен содержать от 8 до 64 символов.'), validate_strong_password])
    confirm_password = PasswordField('Повторите новый пароль', validators=[DataRequired(message='Повторите новый пароль.'), EqualTo('new_password', message='Пароли должны совпадать.')])
    submit = SubmitField('Сбросить пароль')
