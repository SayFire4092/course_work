import os
import secrets
from datetime import datetime, timezone, timedelta
from functools import wraps

from flask import (
    Flask, render_template, redirect, url_for, flash, request,
    session, abort, send_from_directory, jsonify
)
from flask_login import (
    LoginManager, login_user, logout_user, login_required, current_user
)
from werkzeug.utils import secure_filename
import bleach

from config import Config
from extensions import db, csrf
from encryption import encrypt_data, decrypt_data
from models import (
    User, TeacherProfile, Child, Club, Subscription,
    Enrollment, Craft, Review, Payment, UserSession, AuditLog, utc_now
)
from forms import (
    LoginForm, RegisterForm, ProfileEditForm, PasswordChangeForm,
    ChildForm, ClubForm, SubscriptionBuyForm, BookingLessonForm,
    CraftUploadForm, ReviewForm, AdminResetPasswordForm
)

app = Flask(__name__)
app.config.from_object(Config)
app.jinja_env.globals.update(int=int)

# Инициализация синглтонов расширений
db.init_app(app)
csrf.init_app(app)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'
login_manager.login_message = 'Для доступа к этой странице необходимо авторизоваться.'
login_manager.login_message_category = 'warning'


@app.after_request
def apply_security_headers(response):
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://fonts.googleapis.com; "
        "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; "
        "font-src 'self' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "frame-ancestors 'self';"
    )
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    return response


@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


# ─────────────────────────────────────────────
# ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ И АУДИТ
# ─────────────────────────────────────────────
def log_audit(user_id, action, details=None):
    """Фиксация критически важных действий в журнале аудита ИБ."""
    ip = request.headers.get('X-Forwarded-For', request.remote_addr)
    ua = request.user_agent.string[:255] if request.user_agent else None
    log_entry = AuditLog(
        user_id=user_id,
        action=action,
        ip_address=ip,
        user_agent=ua,
        details=details,
        created_at=utc_now()
    )
    db.session.add(log_entry)
    db.session.commit()


def roles_required(*allowed_roles):
    """Декоратор ролевого контроля доступа (RBAC)."""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if not current_user.is_authenticated:
                return redirect(url_for('login', next=request.url))
            if current_user.role not in allowed_roles and not current_user.is_owner:
                log_audit(
                    current_user.id,
                    'ACCESS_DENIED_RBAC',
                    f"Attempted access to {request.path} requiring {allowed_roles}"
                )
                abort(403)
            return f(*args, **kwargs)
        return decorated_function
    return decorator


# ─────────────────────────────────────────────
# ПЕРЕХВАТЧИК СЕССИЙ (5-МИНУТНЫЕ ТОКЕНЫ В БД)
# ─────────────────────────────────────────────
@app.before_request
def validate_session():
    """
    Проверка валидности сессионного токена:
    - Овнер не ограничен сессионным тайм-аутом.
    - Для остальных ролей время жизни сессии составляет строго 5 минут (300 сек).
    - При истечении времени или отзыве токена администратором выполняется принудительный разлогин.
    """
    if request.endpoint in ('static', 'logout', 'login', 'register', 'serve_craft_media'):
        return

    if current_user.is_authenticated:
        if current_user.role == 'owner':
            return

        token = session.get('auth_token')
        if not token:
            logout_user()
            session.pop('auth_token', None)
            flash('Сессия авторизации не найдена. Пожалуйста, выполните вход.', 'warning')
            return redirect(url_for('login'))

        user_sess = UserSession.query.filter_by(token=token).first()
        if not user_sess or not user_sess.is_active:
            logout_user()
            session.pop('auth_token', None)
            flash('Ваша сессия была завершена администратором или отозвана.', 'danger')
            return redirect(url_for('login'))

        if user_sess.is_expired():
            user_sess.is_active = False
            db.session.commit()
            log_audit(current_user.id, 'SESSION_TIMEOUT_EXPIRED', f'Token {token[:12]}... expired after 5 min')
            logout_user()
            session.pop('auth_token', None)
            flash('Срок действия токена авторизации (5 минут) истек. Пожалуйста, войдите снова.', 'info')
            return redirect(url_for('login'))


@app.context_processor
def inject_session_info():
    """Внедрение информации о сессии и оставшемся времени в шаблоны."""
    if current_user.is_authenticated and current_user.role != 'owner':
        token = session.get('auth_token')
        if token:
            user_sess = UserSession.query.filter_by(token=token, is_active=True).first()
            if user_sess and not user_sess.is_expired():
                return {'current_session': user_sess}
    return {'current_session': None}


# ─────────────────────────────────────────────
# ГЛАВНАЯ СТРАНИЦА И КАТАЛОГ КРУЖКОВ
# ─────────────────────────────────────────────
@app.route('/')
def index():
    featured_clubs = Club.query.order_by(Club.id.asc()).limit(4).all()
    recent_crafts = Craft.query.filter_by(is_public_consent=True).order_by(Craft.created_at.desc()).limit(6).all()
    latest_reviews = Review.query.order_by(Review.created_at.desc()).limit(3).all()
    return render_template(
        'index.html',
        featured_clubs=featured_clubs,
        recent_crafts=recent_crafts,
        latest_reviews=latest_reviews
    )


@app.route('/clubs')
def clubs():
    category = request.args.get('category', '')
    query = Club.query
    if category:
        query = query.filter_by(category=category)
    all_clubs = query.all()
    categories = [
        'Робототехника', 'Творчество', 'Интеллект', 'Раннее развитие', 'Спорт'
    ]
    return render_template('clubs.html', clubs=all_clubs, current_category=category, categories=categories)


@app.route('/clubs/<int:club_id>')
def club_detail(club_id):
    club = Club.query.get_or_404(club_id)
    reviews = Review.query.filter_by(club_id=club.id).order_by(Review.created_at.desc()).all()
    public_crafts = Craft.query.filter_by(club_id=club.id, is_public_consent=True).limit(4).all()
    return render_template('club_detail.html', club=club, reviews=reviews, public_crafts=public_crafts)


# ─────────────────────────────────────────────
# АВТОРИЗАЦИЯ И РЕГИСТРАЦИЯ
# ─────────────────────────────────────────────
@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    form = RegisterForm()
    if form.validate_on_submit():
        if User.query.filter_by(email=form.email.data.strip().lower()).first():
            flash('Пользователь с таким email уже зарегистрирован.', 'danger')
            return redirect(url_for('register'))

        new_user = User(
            email=form.email.data.strip().lower(),
            role='parent'
        )
        new_user.set_password(form.password.data)
        new_user.full_name = form.full_name.data.strip()
        new_user.phone = form.phone.data.strip()
        if form.emergency_phone.data:
            new_user.emergency_phone = form.emergency_phone.data.strip()

        db.session.add(new_user)
        db.session.commit()
        log_audit(new_user.id, 'USER_REGISTERED', f"New parent registered: {new_user.email}")
        flash('Регистрация успешно завершена! Теперь войдите со своим паролем.', 'success')
        return redirect(url_for('login'))

    return render_template('register.html', form=form)


@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated and request.method == 'GET':
        return redirect(url_for('index'))
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data.strip().lower()).first()
        if user and user.check_password(form.password.data):
            if current_user.is_authenticated:
                logout_user()
                session.pop('auth_token', None)

            login_user(user)
            session.permanent = True

            # Овнер имеет бессрочный административный сеанс
            if user.role == 'owner':
                session.pop('auth_token', None)
                log_audit(user.id, 'LOGIN_OWNER', "Owner logged in without timeout token")
                flash('Добро пожаловать в систему управления! Вход выполнен под учетной записью Владельца.', 'success')
                return redirect(url_for('admin_dashboard'))

            # Для остальных ролей создается токен со сроком жизни ровно 5 минут (300 сек)
            token = secrets.token_urlsafe(32)
            now = utc_now()
            expires_at = now + timedelta(minutes=5)

            user_sess = UserSession(
                user_id=user.id,
                token=token,
                created_at=now,
                expires_at=expires_at,
                is_active=True,
                ip_address=request.headers.get('X-Forwarded-For', request.remote_addr),
                user_agent=request.user_agent.string[:255] if request.user_agent else None
            )
            db.session.add(user_sess)
            db.session.commit()
            session['auth_token'] = token

            log_audit(user.id, 'LOGIN_SUCCESS', f"User logged in, 5-min session created ({token[:12]}...)")
            flash('Вход успешно выполнен! Время действия безопасной сессии — 5 минут.', 'success')

            if user.role in ('admin', 'owner'):
                return redirect(url_for('admin_dashboard'))
            return redirect(url_for('profile'))

        flash('Неверный адрес электронной почты или пароль.', 'danger')
        log_audit(None, 'LOGIN_FAILED', f"Failed login attempt for email: {form.email.data}")
    elif request.method == 'POST':
        for field, errors in form.errors.items():
            for error in errors:
                flash(f"Ошибка валидации ({field}): {error}", "danger")

    return render_template('login.html', form=form)


@app.route('/logout')
@login_required
def logout():
    token = session.get('auth_token')
    if token:
        user_sess = UserSession.query.filter_by(token=token).first()
        if user_sess:
            user_sess.is_active = False
            db.session.commit()
    log_audit(current_user.id, 'LOGOUT', "User explicitly logged out")
    logout_user()
    session.pop('auth_token', None)
    flash('Вы успешно вышли из системы.', 'info')
    return redirect(url_for('index'))


# ─────────────────────────────────────────────
# ЛИЧНЫЙ КАБИНЕТ РОДИТЕЛЯ / СОТРУДНИКА
# ─────────────────────────────────────────────
@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    form = ProfileEditForm(
        full_name=current_user.full_name,
        phone=current_user.phone,
        emergency_phone=current_user.emergency_phone
    )
    pwd_form = PasswordChangeForm()
    child_form = ChildForm()

    if form.validate_on_submit() and 'submit_profile' in request.form:
        current_user.full_name = form.full_name.data.strip()
        current_user.phone = form.phone.data.strip()
        if form.emergency_phone.data:
            current_user.emergency_phone = form.emergency_phone.data.strip()
        db.session.commit()
        log_audit(current_user.id, 'PROFILE_UPDATED', "User updated personal contact information")
        flash('Персональные данные успешно обновлены (сохранены в зашифрованном виде).', 'success')
        return redirect(url_for('profile'))

    # Загружаем детей родителя или группы преподавателя
    children = []
    my_subscriptions = []
    upcoming_enrollments = []
    taught_clubs = []

    if current_user.role == 'parent':
        children = Child.query.filter_by(parent_id=current_user.id).all()
        my_subscriptions = Subscription.query.filter_by(parent_id=current_user.id, is_active=True).all()
        child_ids = [c.id for c in children]
        if child_ids:
            upcoming_enrollments = Enrollment.query.filter(
                Enrollment.child_id.in_(child_ids),
                Enrollment.lesson_date >= utc_now()
            ).order_by(Enrollment.lesson_date.asc()).limit(10).all()
    elif current_user.role == 'teacher':
        taught_clubs = Club.query.filter_by(teacher_id=current_user.id).all()

    return render_template(
        'profile.html',
        form=form,
        pwd_form=pwd_form,
        child_form=child_form,
        children=children,
        my_subscriptions=my_subscriptions,
        upcoming_enrollments=upcoming_enrollments,
        taught_clubs=taught_clubs
    )


@app.route('/profile/password', methods=['POST'])
@login_required
def change_password():
    form = PasswordChangeForm()
    if form.validate_on_submit():
        if not current_user.check_password(form.current_password.data):
            flash('Текущий пароль введен неверно!', 'danger')
            return redirect(url_for('profile'))
        current_user.set_password(form.new_password.data)
        db.session.commit()
        log_audit(current_user.id, 'PASSWORD_CHANGED', "User changed their password")
        flash('Пароль успешно изменен.', 'success')
    else:
        for field, errors in form.errors.items():
            for error in errors:
                flash(f'Ошибка: {error}', 'danger')
    return redirect(url_for('profile'))


# ─────────────────────────────────────────────
# УПРАВЛЕНИЕ ДЕТЬМИ (РОДИТЕЛЬ) И ФОТО
# ─────────────────────────────────────────────
@app.route('/children/add', methods=['POST'])
@login_required
@roles_required('parent')
def add_child():
    form = ChildForm()
    if form.validate_on_submit():
        photo_filename = None
        if form.photo.data:
            file = form.photo.data
            ext = os.path.splitext(file.filename)[1].lower()
            if ext in ('.jpg', '.jpeg', '.png', '.webp'):
                photo_filename = f"child_{secrets.token_hex(8)}{ext}"
                target_dir = os.path.join(app.config['UPLOAD_FOLDER'], 'children_photos')
                os.makedirs(target_dir, exist_ok=True)
                file.save(os.path.join(target_dir, photo_filename))

        new_child = Child(
            parent_id=current_user.id,
            first_name=form.first_name.data.strip(),
            birth_date=form.birth_date.data,
            notes=form.notes.data.strip() if form.notes.data else None,
            photo_filename=photo_filename
        )
        db.session.add(new_child)
        db.session.commit()
        log_audit(current_user.id, 'CHILD_ADDED', f"Child {new_child.first_name} added by parent")
        flash(f'Профиль ребенка «{new_child.first_name}» успешно добавлен!', 'success')
    else:
        for field, errors in form.errors.items():
            for error in errors:
                flash(f'Ошибка при добавлении ребенка: {error}', 'danger')
    return redirect(url_for('profile'))


# ─────────────────────────────────────────────
# ЗАЩИЩЕННАЯ РАЗДАЧА ФОТО ДЕТЕЙ И ПОДЕЛОК (ANTI-IDOR)
# ─────────────────────────────────────────────
@app.route('/media/children/<int:child_id>/photo')
@login_required
def serve_child_photo(child_id):
    """
    Защищенный контроллер раздачи фотографий детей:
    - Проверяет родство (parent_id == current_user.id)
    - Проверяет статус сотрудника (преподаватель группы ребенка)
    - Доступ разрешен администратору и овнеру
    - Пресекает IDOR-атаки на перебор идентификаторов детей
    """
    child = Child.query.get_or_404(child_id)

    is_parent = (child.parent_id == current_user.id)
    is_admin = current_user.is_admin
    is_teacher_of_child = False

    if current_user.role == 'teacher':
        teacher_club_ids = [c.id for c in Club.query.filter_by(teacher_id=current_user.id).all()]
        enrolled = Enrollment.query.filter(
            Enrollment.child_id == child.id,
            Enrollment.club_id.in_(teacher_club_ids)
        ).first()
        if enrolled:
            is_teacher_of_child = True

    if not (is_parent or is_admin or is_teacher_of_child):
        log_audit(
            current_user.id,
            'IDOR_ATTEMPT_CHILD_PHOTO',
            f"User {current_user.id} unauthorized attempt to access child #{child_id} photo"
        )
        abort(403)

    if not child.photo_filename:
        abort(404)

    target_dir = os.path.join(app.config['UPLOAD_FOLDER'], 'children_photos')
    return send_from_directory(target_dir, child.photo_filename)


@app.route('/media/crafts/<int:craft_id>')
def serve_craft_media(craft_id):
    """
    Защищенный контроллер раздачи фотографий поделок:
    - Если poделка опубликована с согласием (is_public_consent=True) — доступна всем.
    - Если приватная — доступ строго родителю ребенка, преподавателю кружка или администратору.
    """
    craft = Craft.query.get_or_404(craft_id)

    if not craft.is_public_consent:
        if not current_user.is_authenticated:
            abort(403)
        is_parent = (craft.child.parent_id == current_user.id)
        is_admin = current_user.is_admin
        is_teacher = (craft.club.teacher_id == current_user.id)
        if not (is_parent or is_admin or is_teacher):
            log_audit(
                current_user.id,
                'IDOR_ATTEMPT_PRIVATE_CRAFT',
                f"User {current_user.id} unauthorized attempt to access private craft #{craft_id}"
            )
            abort(403)

    target_dir = os.path.join(app.config['UPLOAD_FOLDER'], 'crafts')
    return send_from_directory(target_dir, craft.filename)


# ─────────────────────────────────────────────
# ГАЛЕРЕЯ ПОДЕЛОК (CRAFTS) И ЗАГРУЗКА
# ─────────────────────────────────────────────
@app.route('/crafts')
def crafts_gallery():
    club_id = request.args.get('club_id', type=int)
    query = Craft.query.filter_by(is_public_consent=True)
    if club_id:
        query = query.filter_by(club_id=club_id)
    public_crafts = query.order_by(Craft.created_at.desc()).all()
    clubs = Club.query.all()
    return render_template('crafts.html', crafts=public_crafts, clubs=clubs, selected_club_id=club_id)


@app.route('/crafts/<int:craft_id>')
def craft_detail(craft_id):
    craft = Craft.query.get_or_404(craft_id)
    # Проверка доступа к деталям поделки
    if not craft.is_public_consent:
        if not current_user.is_authenticated:
            flash('Данная поделка является приватной работой и доступна только родителям автора.', 'warning')
            return redirect(url_for('crafts_gallery'))
        is_author_parent = (craft.child.parent_id == current_user.id)
        is_teacher = (craft.club.teacher_id == current_user.id)
        if not (is_author_parent or is_teacher or current_user.is_admin):
            log_audit(
                current_user.id,
                'UNAUTHORIZED_CRAFT_VIEW',
                f"Unauthorized view attempt for private craft #{craft_id}"
            )
            flash('У вас нет прав для просмотра этой приватной работы.', 'danger')
            return redirect(url_for('crafts_gallery'))

    return render_template('craft_detail.html', craft=craft)


@app.route('/crafts/upload', methods=['GET', 'POST'])
@login_required
def upload_craft():
    form = CraftUploadForm()

    # Заполнение вариантов для SelectField
    if current_user.role == 'parent':
        children = Child.query.filter_by(parent_id=current_user.id).all()
        form.child_id.choices = [(c.id, c.first_name) for c in children]
    elif current_user.role in ('teacher', 'admin', 'owner'):
        children = Child.query.all()
        form.child_id.choices = [(c.id, f"{c.first_name} (Родитель: {c.parent.email})") for c in children]

    clubs = Club.query.all()
    form.club_id.choices = [(c.id, f"{c.name} ({c.category})") for c in clubs]

    if not form.child_id.choices:
        flash('Для загрузки поделки сначала добавьте профиль ребенка в Личном кабинете.', 'warning')
        return redirect(url_for('profile'))

    if form.validate_on_submit():
        file = form.image.data
        ext = os.path.splitext(file.filename)[1].lower()
        if ext not in ('.jpg', '.jpeg', '.png', '.webp'):
            flash('Разрешены только графические файлы (JPG, PNG, WEBP)!', 'danger')
            return render_template('upload_craft.html', form=form)

        filename = f"craft_{secrets.token_hex(8)}{ext}"
        target_dir = os.path.join(app.config['UPLOAD_FOLDER'], 'crafts')
        os.makedirs(target_dir, exist_ok=True)
        file.save(os.path.join(target_dir, filename))

        # Очистка описания от потенциального XSS-кода через bleach
        safe_title = bleach.clean(form.title.data.strip(), tags=[], strip=True)
        safe_desc = bleach.clean(form.description.data.strip(), tags=[], strip=True) if form.description.data else ""

        craft = Craft(
            child_id=form.child_id.data,
            club_id=form.club_id.data,
            title=safe_title,
            description=safe_desc,
            filename=filename,
            is_public_consent=form.is_public_consent.data,
            created_at=utc_now()
        )
        db.session.add(craft)
        db.session.commit()
        log_audit(current_user.id, 'CRAFT_UPLOADED', f"Craft '{safe_title}' uploaded for child #{craft.child_id}")
        flash('Поделка успешно добавлена в галерею!', 'success')
        return redirect(url_for('crafts_gallery'))

    return render_template('upload_craft.html', form=form)


# ─────────────────────────────────────────────
# АБОНЕМЕНТЫ И ЗАЩИТА ОТ PRICE TAMPERING
# ─────────────────────────────────────────────
@app.route('/subscriptions')
@login_required
def subscriptions():
    user_subs = Subscription.query.filter_by(parent_id=current_user.id).order_by(Subscription.purchased_at.desc()).all()
    clubs = Club.query.all()
    children = Child.query.filter_by(parent_id=current_user.id).all()
    return render_template('subscriptions.html', subscriptions=user_subs, clubs=clubs, children=children)


@app.route('/subscriptions/buy', methods=['GET', 'POST'])
@login_required
@roles_required('parent')
def buy_subscription():
    children = Child.query.filter_by(parent_id=current_user.id).all()
    clubs = Club.query.all()

    if not children:
        flash('Перед оформлением абонемента необходимо добавить профиль ребенка.', 'warning')
        return redirect(url_for('profile'))

    form = SubscriptionBuyForm()
    form.child_id.choices = [(c.id, c.first_name) for c in children]
    form.club_id.choices = [(c.id, f"{c.name} — {int(c.price_per_lesson)} руб/зан") for c in clubs]

    if form.validate_on_submit():
        club = Club.query.get_or_404(form.club_id.data)
        child = Child.query.get_or_404(form.child_id.data)

        # Проверка принадлежности ребенка текущему родителю (Anti-IDOR)
        if child.parent_id != current_user.id:
            log_audit(
                current_user.id,
                'IDOR_ATTEMPT_SUBSCRIPTION',
                f"Parent {current_user.id} tried buying subscription for alien child {child.id}"
            )
            abort(403)

        lessons = form.total_lessons.data
        # Серверный расчет эталонной цены (защита от модификации в браузере)
        base_price = club.price_per_lesson * lessons
        discount = 0.05 if lessons == 8 else (0.10 if lessons == 16 else 0.0)
        expected_price = round(base_price * (1.0 - discount), 2)

        submitted_price = float(form.expected_price.data)

        # Контроль целостности стоимости (Price Tampering)
        if abs(submitted_price - expected_price) > 0.01:
            log_audit(
                current_user.id,
                'PRICE_TAMPERING_DETECTED',
                f"Tampering attempt: submitted {submitted_price}, expected {expected_price}"
            )
            flash('Попытка фальсификации стоимости абонемента! Транзакция заблокирована системой ИБ.', 'danger')
            return redirect(url_for('subscriptions'))

        # Создание абонемента
        now = utc_now()
        sub = Subscription(
            parent_id=current_user.id,
            child_id=child.id,
            club_id=club.id,
            total_lessons=lessons,
            remaining_lessons=lessons,
            price=expected_price,
            purchased_at=now,
            expires_at=now + timedelta(days=90),
            is_active=True
        )
        db.session.add(sub)
        db.session.flush()

        # Создание платежной транзакции с шифрованием референса
        payment = Payment(
            subscription_id=sub.id,
            payer_id=current_user.id,
            amount=expected_price,
            status='paid',
            created_at=now
        )
        payment.transaction_ref = f"TX-KIDS-2026-{secrets.token_hex(8).upper()}"
        db.session.add(payment)
        db.session.commit()

        log_audit(
            current_user.id,
            'SUBSCRIPTION_PURCHASED',
            f"Subscription #{sub.id} bought for {expected_price} RUB (Ref: {payment.transaction_ref})"
        )
        flash(f'Абонемент на кружок «{club.name}» успешно оформлен и оплачен!', 'success')
        return redirect(url_for('subscriptions'))

    return render_template('payment.html', form=form, clubs=clubs)


# ─────────────────────────────────────────────
# ЗАПИСЬ НА ЗАНЯТИЯ (BOOKING)
# ─────────────────────────────────────────────
@app.route('/booking', methods=['GET', 'POST'])
@login_required
@roles_required('parent')
def booking():
    children = Child.query.filter_by(parent_id=current_user.id).all()
    clubs = Club.query.all()

    if not children:
        flash('Для записи на занятия сначала добавьте ребенка в Личном кабинете.', 'warning')
        return redirect(url_for('profile'))

    form = BookingLessonForm()
    form.child_id.choices = [(c.id, c.first_name) for c in children]
    form.club_id.choices = [(c.id, c.name) for c in clubs]

    # Список активных абонементов родителя
    subs = Subscription.query.filter_by(parent_id=current_user.id, is_active=True).all()
    form.subscription_id.choices = [(0, 'Без абонемента (разовая оплата)')] + [
        (s.id, f"Абонемент #{s.id} ({s.club.name}, ост: {s.remaining_lessons} зан.)") for s in subs if s.remaining_lessons > 0
    ]

    if form.validate_on_submit():
        child = Child.query.get_or_404(form.child_id.data)
        if child.parent_id != current_user.id:
            abort(403)

        club = Club.query.get_or_404(form.club_id.data)
        slot_date = form.lesson_date.data
        time_parts = [int(p) for p in form.time_slot.data.split(':')]
        lesson_datetime = datetime(slot_date.year, slot_date.month, slot_date.day, time_parts[0], time_parts[1])

        sub_id = form.subscription_id.data if form.subscription_id.data != 0 else None
        if sub_id:
            selected_sub = Subscription.query.get(sub_id)
            if not selected_sub or selected_sub.parent_id != current_user.id or selected_sub.remaining_lessons <= 0:
                flash('Выбранный абонемент недействителен или на нем закончились занятия.', 'danger')
                return render_template('booking.html', form=form)
            selected_sub.remaining_lessons -= 1
            if selected_sub.remaining_lessons == 0:
                selected_sub.is_active = False

        enrollment = Enrollment(
            club_id=club.id,
            child_id=child.id,
            subscription_id=sub_id,
            lesson_date=lesson_datetime,
            status='scheduled'
        )
        db.session.add(enrollment)
        db.session.commit()

        log_audit(
            current_user.id,
            'BOOKING_CREATED',
            f"Child {child.first_name} booked for {club.name} on {lesson_datetime}"
        )
        flash(f'Ребенок «{child.first_name}» успешно записан на занятие кружка «{club.name}»!', 'success')
        return redirect(url_for('profile'))

    return render_template('booking.html', form=form)


# ─────────────────────────────────────────────
# КАБИНЕТ ПРЕПОДАВАТЕЛЯ: ЖУРНАЛ ГРУППЫ И ПОСЕЩАЕМОСТЬ
# ─────────────────────────────────────────────
@app.route('/teacher/clubs/<int:club_id>')
@login_required
@roles_required('teacher', 'admin', 'owner')
def teacher_club_journal(club_id):
    """Просмотр группы кружка, защищённых фото учеников и отметка посещаемости."""
    club = Club.query.get_or_404(club_id)
    if club.teacher_id != current_user.id and not current_user.is_admin:
        log_audit(
            current_user.id,
            'ACCESS_DENIED_TEACHER_CLUB',
            f"Teacher {current_user.id} attempted access to foreign club #{club_id}"
        )
        abort(403)

    enrollments = (
        Enrollment.query
        .filter_by(club_id=club.id)
        .order_by(Enrollment.lesson_date.desc())
        .limit(50)
        .all()
    )
    return render_template('teacher_club.html', club=club, enrollments=enrollments)


@app.route('/teacher/enrollments/<int:enrollment_id>/status', methods=['POST'])
@login_required
@roles_required('teacher', 'admin', 'owner')
def teacher_mark_attendance(enrollment_id):
    """Отметка посещаемости занятия с санитизацией комментария педагога."""
    enrollment = Enrollment.query.get_or_404(enrollment_id)
    if enrollment.club.teacher_id != current_user.id and not current_user.is_admin:
        abort(403)

    new_status = request.form.get('status', '')
    if new_status not in ('scheduled', 'attended', 'missed', 'cancelled'):
        flash('Некорректный статус посещаемости.', 'danger')
        return redirect(url_for('teacher_club_journal', club_id=enrollment.club_id))

    raw_comment = request.form.get('teacher_comment', '').strip()
    clean_comment = bleach.clean(raw_comment, tags=[], strip=True) if raw_comment else None

    enrollment.status = new_status
    if clean_comment is not None:
        enrollment.teacher_comment = clean_comment
    db.session.commit()

    log_audit(
        current_user.id,
        'ATTENDANCE_UPDATED',
        f"Enrollment #{enrollment.id} marked as '{new_status}' for club #{enrollment.club_id}"
    )
    flash('Статус посещения успешно обновлён.', 'success')
    return redirect(url_for('teacher_club_journal', club_id=enrollment.club_id))


# ─────────────────────────────────────────────
# ОТЗЫВЫ (REVIEWS) С ЗАЩИТОЙ ОТ STORED XSS
# ─────────────────────────────────────────────
@app.route('/reviews', methods=['GET', 'POST'])
def reviews():
    form = ReviewForm()
    clubs = Club.query.all()
    form.club_id.choices = [(c.id, c.name) for c in clubs]

    if current_user.is_authenticated and form.validate_on_submit():
        # Санитизация пользовательского ввода библиотекой bleach (Anti-Stored XSS)
        clean_comment = bleach.clean(
            form.comment.data.strip(),
            tags=[],       # Полный запрет HTML-тегов (<script>, <iframe>, <img> и т.д.)
            strip=True     # Удаление тегов
        )

        review = Review(
            club_id=form.club_id.data,
            parent_id=current_user.id,
            rating=form.rating.data,
            comment=clean_comment,
            created_at=utc_now()
        )
        db.session.add(review)
        db.session.commit()
        log_audit(current_user.id, 'REVIEW_POSTED', f"Review posted for club #{form.club_id.data}")
        flash('Спасибо за ваш отзыв! Он опубликован в системе.', 'success')
        return redirect(url_for('reviews'))

    all_reviews = Review.query.order_by(Review.created_at.desc()).all()
    return render_template('reviews.html', form=form, reviews=all_reviews)


# ─────────────────────────────────────────────
# ПАНЕЛЬ АДМИНИСТРАТОРА (RBAC И УПРАВЛЕНИЕ ИБ)
# ─────────────────────────────────────────────
@app.route('/admin')
@login_required
@roles_required('admin', 'owner')
def admin_dashboard():
    users_list = User.query.order_by(User.id.asc()).all()
    active_sessions = UserSession.query.filter_by(is_active=True).order_by(UserSession.created_at.desc()).all()
    recent_logs = AuditLog.query.order_by(AuditLog.created_at.desc()).limit(20).all()
    stats = {
        'users_count': User.query.count(),
        'children_count': Child.query.count(),
        'clubs_count': Club.query.count(),
        'enrollments_count': Enrollment.query.count(),
        'active_sessions_count': len(active_sessions)
    }
    return render_template(
        'admin.html',
        users=users_list,
        sessions=active_sessions,
        logs=recent_logs,
        stats=stats
    )


@app.route('/admin/users/<int:user_id>/password', methods=['POST'])
@login_required
@roles_required('admin', 'owner')
def admin_reset_password(user_id):
    target_user = User.query.get_or_404(user_id)
    # Проверка иерархических прав can_manage_user
    if not current_user.can_manage_user(target_user):
        log_audit(
            current_user.id,
            'UNAUTHORIZED_PW_RESET_ATTEMPT',
            f"Admin {current_user.id} tried resetting password of higher/equal user {target_user.id}"
        )
        flash('Ошибка доступа: администратор не может менять пароли других администраторов и владельца!', 'danger')
        return redirect(url_for('admin_dashboard'))

    new_password = request.form.get('new_password')
    if not new_password or len(new_password) < 6:
        flash('Пароль должен содержать минимум 6 символов.', 'danger')
        return redirect(url_for('admin_dashboard'))

    target_user.set_password(new_password)
    db.session.commit()
    log_audit(
        current_user.id,
        'ADMIN_PASSWORD_RESET',
        f"Password for user {target_user.email} (ID #{target_user.id}) reset by {current_user.email}"
    )
    flash(f'Пароль пользователя {target_user.email} успешно обновлен.', 'success')
    return redirect(url_for('admin_dashboard'))


@app.route('/admin/sessions/<int:session_id>/revoke', methods=['POST'])
@login_required
@roles_required('admin', 'owner')
def admin_revoke_session(session_id):
    sess = UserSession.query.get_or_404(session_id)
    if not current_user.can_logout_user(sess.user):
        log_audit(
            current_user.id,
            'UNAUTHORIZED_SESSION_REVOKE',
            f"Admin tried revoking session of user #{sess.user_id}"
        )
        flash('Ошибка доступа: недостаточно прав для отзыва сессии данного пользователя!', 'danger')
        return redirect(url_for('admin_dashboard'))

    sess.is_active = False
    db.session.commit()
    log_audit(
        current_user.id,
        'SESSION_FORCE_REVOKED',
        f"Session #{sess.id} for user #{sess.user_id} revoked by admin"
    )
    flash(f'Сессия #{sess.id} пользователя {sess.user.email} успешно отозвана.', 'warning')
    return redirect(url_for('admin_dashboard'))


@app.route('/admin/users/<int:user_id>/view_contacts')
@login_required
@roles_required('admin', 'owner')
def admin_view_parent_contacts(user_id):
    """
    Контролируемый доступ администратора к расшифрованным персональным данным родителя.
    Каждое обращение фиксируется в аудите ИБ (152-ФЗ).
    """
    parent = User.query.get_or_404(user_id)
    if not current_user.can_manage_user(parent):
        log_audit(
            current_user.id,
            'UNAUTHORIZED_CONTACT_VIEW',
            f"Admin {current_user.email} tried viewing contacts of higher/equal user #{parent.id}"
        )
        return jsonify({'error': 'Недостаточно прав для просмотра контактов данного пользователя.'}), 403

    log_audit(
        current_user.id,
        'VIEW_PARENT_CONTACT_FULL',
        f"Admin {current_user.email} inspected full decrypted contacts of parent {parent.email} (ID #{parent.id})"
    )
    return jsonify({
        'user_id': parent.id,
        'email': parent.email,
        'full_name': parent.full_name,
        'phone': parent.phone,
        'emergency_phone': parent.emergency_phone
    })


# ─────────────────────────────────────────────
# ОБРАБОТЧИКИ ОШИБОК
# ─────────────────────────────────────────────
@app.errorhandler(403)
def forbidden_error(e):
    return render_template('base.html', error_code=403, error_title="403 Доступ запрещен",
                           error_msg="У вашей учетной записи недостаточно прав для выполнения этого действия."), 403


@app.errorhandler(404)
def not_found_error(e):
    return render_template('base.html', error_code=404, error_title="404 Страница не найдена",
                           error_msg="Запрошенный ресурс или объект не существует."), 404


if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True, port=5000)
