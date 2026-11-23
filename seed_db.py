import os
import random
import secrets
import shutil
from datetime import datetime, date, timedelta
from faker import Faker
from PIL import Image, ImageDraw, ImageFont

from app import app
from extensions import db
from models import (
    User, TeacherProfile, Child, Club, Subscription,
    Enrollment, Craft, Review, Payment, AuditLog, utc_now
)

fake = Faker('ru_RU')

def create_placeholder_image(path, text, bg_color=(100, 149, 237), size=(400, 300)):
    """Создает красочное графическое изображение-заглушку с текстом."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    img = Image.new('RGB', size, color=bg_color)
    draw = ImageDraw.Draw(img)
    
    # Рисуем декоративные фигуры
    draw.rectangle([10, 10, size[0]-10, size[1]-10], outline=(255, 255, 255), width=3)
    draw.ellipse([size[0]//4, size[1]//4, size[0]*3//4, size[1]*3//4], outline=(240, 240, 240), width=2)
    
    # Простой текст по центру
    draw.text((size[0]//2 - 60, size[1]//2 - 10), text, fill=(255, 255, 255))
    img.save(path, format='PNG')


def seed_database():
    with app.app_context():
        print("⚡ Очистка и пересоздание таблиц базы данных...")
        db.drop_all()
        db.create_all()

        crafts_dir = os.path.join(app.config['UPLOAD_FOLDER'], 'crafts')
        children_dir = os.path.join(app.config['UPLOAD_FOLDER'], 'children_photos')
        assets_dir = os.path.join(app.config['UPLOAD_FOLDER'], 'assets')
        os.makedirs(crafts_dir, exist_ok=True)
        os.makedirs(children_dir, exist_ok=True)
        os.makedirs(assets_dir, exist_ok=True)

        print("👤 Создание 4 системных демонстрационных аккаунтов...")
        # 1. Руководитель / Владелец
        owner = User(
            email='owner@center-kids2026.ru',
            role='owner'
        )
        owner.set_password('owner123')
        owner.full_name = 'Сафонов Алексей Владиславович (Руководитель)'
        owner.phone = '+7 (999) 111-22-33'
        owner.emergency_phone = '+7 (999) 000-00-01'

        # 2. Администратор
        admin = User(
            email='admin@center-kids2026.ru',
            role='admin'
        )
        admin.set_password('admin123')
        admin.full_name = 'Иванова Екатерина Сергеевна (Администратор)'
        admin.phone = '+7 (999) 222-33-44'
        admin.emergency_phone = '+7 (999) 000-00-02'

        # 3. Преподаватель (Сотрудник)
        teacher1 = User(
            email='teacher1@center-kids2026.ru',
            role='teacher'
        )
        teacher1.set_password('worker123')
        teacher1.full_name = 'Смирнов Дмитрий Павлович'
        teacher1.phone = '+7 (999) 333-44-55'
        teacher1.emergency_phone = '+7 (999) 000-00-03'

        # 4. Родитель (Клиент)
        parent1 = User(
            email='parent1@center-kids2026.ru',
            role='parent'
        )
        parent1.set_password('client123')
        parent1.full_name = 'Кузнецова Ольга Михайловна'
        parent1.phone = '+7 (915) 777-88-99'
        parent1.emergency_phone = '+7 (905) 555-12-34'

        # Дополнительный второй родитель для демонстрации разграничения доступа (Anti-IDOR)
        parent2 = User(
            email='parent2@center-kids2026.ru',
            role='parent'
        )
        parent2.set_password('client123')
        parent2.full_name = 'Волков Андрей Николаевич'
        parent2.phone = '+7 (920) 444-55-66'
        parent2.emergency_phone = '+7 (920) 111-22-33'

        db.session.add_all([owner, admin, teacher1, parent1, parent2])
        db.session.flush()

        # Профиль первого преподавателя
        t1_profile = TeacherProfile(
            user_id=teacher1.id,
            specialization='Педагог по робототехнике и конструированию LEGO Education',
            experience_years=6,
            bio='Выпускник МГТУ им. Баумана. Победитель региональных соревнований WorldSkills по мобильной робототехнике.'
        )
        db.session.add(t1_profile)

        print("👥 Генерация 100 реалистичных пользователей (родители и педагоги)...")
        teachers_pool = [teacher1]
        parents_pool = [parent1, parent2]

        # Добавим еще 10 педагогов
        for _ in range(10):
            t_user = User(
                email=fake.unique.ascii_safe_email(),
                role='teacher'
            )
            t_user.set_password('worker123')
            t_user.full_name = fake.name()
            t_user.phone = fake.phone_number()
            t_user.emergency_phone = fake.phone_number()
            db.session.add(t_user)
            db.session.flush()

            t_prof = TeacherProfile(
                user_id=t_user.id,
                specialization=random.choice([
                    'Преподаватель изобразительного искусства и академического рисунка',
                    'Инструктор по шахматам (кандидат в мастера спорта)',
                    'Педагог раннего развития и логопедической подготовки',
                    'Мастер гончарного дела и художественной керамики',
                    'Преподаватель ментальной арифметики и спидкубинга'
                ]),
                experience_years=random.randint(2, 15),
                bio=fake.paragraph(nb_sentences=3)
            )
            db.session.add(t_prof)
            teachers_pool.append(t_user)

        # Добавим 90 родителей
        for _ in range(90):
            p_user = User(
                email=fake.unique.ascii_safe_email(),
                role='parent'
            )
            p_user.set_password('client123')
            p_user.full_name = fake.name()
            p_user.phone = fake.phone_number()
            p_user.emergency_phone = fake.phone_number()
            db.session.add(p_user)
            parents_pool.append(p_user)

        db.session.commit()

        print("🎨 Создание тематических кружков и секций...")
        clubs_data = [
            ("Робототехника LEGO WeDo 2.0", "Робототехника", "Сборка механизмов, датчиков и программирование базовых алгоритмов движения для юных инженеров.", "5-8 лет", 850.0, "Пн, Ср 16:00", 10),
            ("Продвинутая робототехника Mindstorms EV3", "Робототехника", "Конструирование соревновательных роботов, работа с гироскопами, ультразвуком и кодом на Python.", "9-14 лет", 950.0, "Вт, Чт 17:30", 8),
            ("Гончарная мастерская и керамика", "Творчество", "Работа за настоящим гончарным кругом, ручная лепка из белой и красной глины, обжиг и глазурование.", "6-12 лет", 900.0, "Сб 11:00", 6),
            ("Юный Пикассо: акварель и пастель", "Творчество", "Основы композиции, светотени, цветоведения. Работа с маслом, гуашью и мягкой пастелью.", "4-9 лет", 750.0, "Ср, Пт 15:00", 12),
            ("Шахматное королевство", "Интеллект", "Тактические комбинации, дебютные стратегии, развитие логического и пространственного мышления.", "5-12 лет", 700.0, "Вт, Пт 16:30", 10),
            ("Ментальная арифметика и абакус", "Интеллект", "Скоростной устный счет, развитие синхронной работы обоих полушарий головного мозга.", "5-9 лет", 800.0, "Пн, Чт 15:00", 10),
            ("Подготовка к школе: «Будущий отличник»", "Раннее развитие", "Обучение чтению по кубикам Зайцева, каллиграфическая пропись, логика и математика.", "5-7 лет", 750.0, "Пн, Ср, Пт 10:00", 12),
            ("Английский для малышей «Happy Kids»", "Раннее развитие", "Игровой формат погружения в англоязычную среду: песенки, сказки, интерактивные сценки.", "4-7 лет", 800.0, "Вт, Чт 11:00", 10),
            ("Мультипликация и пластилиновая анимация", "Творчество", "Создание авторских мультфильмов: лепка персонажей, покадровая съемка (stop-motion), озвучка.", "7-12 лет", 850.0, "Сб 14:00", 8),
            ("Столярное дело для мальчиков и девочек", "Творчество", "Безопасная работа с ручным инструментом, изготовление скворечников, деревянных игрушек и полок.", "8-14 лет", 900.0, "Вс 12:00", 6),
            ("Детская йога и ЛФК «Здоровая осанка»", "Спорт", "Укрепление мышечного корсета, упражнения на гибкость, профилактика плоскостопия и сколиоза.", "4-10 лет", 650.0, "Вт, Чт 16:00", 12),
            ("Театральная студия «Лукоморье»", "Творчество", "Сценическая речь, актерское мастерство, преодоление застенчивости, постановка сказок.", "5-11 лет", 750.0, "Ср, Сб 17:00", 12)
        ]

        clubs_pool = []
        for i, c_data in enumerate(clubs_data):
            assigned_teacher = teachers_pool[i % len(teachers_pool)]
            club = Club(
                name=c_data[0],
                category=c_data[1],
                description=c_data[2],
                age_range=c_data[3],
                price_per_lesson=c_data[4],
                teacher_id=assigned_teacher.id,
                schedule_info=c_data[5],
                max_capacity=c_data[6],
                created_at=datetime(2026, 1, 5)
            )
            db.session.add(club)
            clubs_pool.append(club)

        db.session.commit()

        print("👶 Создание профилей детей и генерация защищенных фото...")
        children_pool = []
        
        # Дети демонстрационных родителей (используем реальные загруженные фотографии)
        demo_children_data = [
            (parent1, "Михаил", date(2019, 5, 14), "Увлекается конструкторами LEGO, аллергия на цитрусовые", "мальчик1.jpg"),
            (parent1, "Алиса", date(2021, 8, 22), "Любит рисовать красками, проявляет интерес к пению", "девочка2.jpg"),
            (parent2, "Тимофей", date(2018, 11, 3), "Хорошо играет в шахматы, занимается гимнастикой", "мальчик2.jpg")
        ]

        for p_obj, c_name, b_date, c_notes, img_src in demo_children_data:
            img_filename = f"child_demo_{p_obj.id}_{c_name.lower()}.jpg"
            src_path = os.path.join(assets_dir, img_src)
            dest_path = os.path.join(children_dir, img_filename)
            if os.path.exists(src_path):
                shutil.copy2(src_path, dest_path)
            else:
                create_placeholder_image(dest_path, f"Фото: {c_name}")

            ch = Child(
                parent_id=p_obj.id,
                first_name=c_name,
                birth_date=b_date,
                notes=c_notes,
                photo_filename=img_filename,
                created_at=datetime(2026, 1, 10)
            )
            db.session.add(ch)
            children_pool.append(ch)

        # Остальные дети для других родителей (с привязкой реальных портретов)
        for p in parents_pool[2:]:
            num_kids = random.choices([1, 2, 3], weights=[0.6, 0.35, 0.05])[0]
            for _ in range(num_kids):
                c_name = fake.first_name()
                b_year = random.randint(2016, 2022)
                b_month = random.randint(1, 12)
                b_day = random.randint(1, 28)
                
                # Привязка реалистичного фото
                img_fn = f"child_{secrets.token_hex(6)}.jpg"
                dest_path = os.path.join(children_dir, img_fn)
                
                # Определение пола по окончанию имени
                is_girl = c_name.lower().endswith(('а', 'я')) and c_name.lower() not in ('илья', 'никита')
                src_img = random.choice(['девочка1.jpg', 'девочка2.jpg', 'девочка3.jpg']) if is_girl else random.choice(['мальчик1.jpg', 'мальчик2.jpg', 'мальчик3.jpg'])
                src_path = os.path.join(assets_dir, src_img)

                if os.path.exists(src_path):
                    shutil.copy2(src_path, dest_path)
                else:
                    create_placeholder_image(dest_path, f"Ребенок: {c_name}")

                ch = Child(
                    parent_id=p.id,
                    first_name=c_name,
                    birth_date=date(b_year, b_month, b_day),
                    notes=fake.sentence(nb_words=6) if random.random() < 0.4 else None,
                    photo_filename=img_fn,
                    created_at=datetime(2026, 1, 10)
                )
                db.session.add(ch)
                children_pool.append(ch)

        db.session.commit()

        print("🎟️ Создание абонементов и платежных транзакций 2026 года...")
        subscriptions_pool = []
        for ch in children_pool[:120]:
            chosen_club = random.choice(clubs_pool)
            lessons_pkg = random.choice([4, 8, 16])
            discount = 0.05 if lessons_pkg == 8 else (0.10 if lessons_pkg == 16 else 0.0)
            cost = round(chosen_club.price_per_lesson * lessons_pkg * (1.0 - discount), 2)
            
            p_date = fake.date_time_between(start_date=datetime(2026, 1, 15), end_date=datetime(2026, 6, 1))
            exp_date = p_date + timedelta(days=90)
            
            sub = Subscription(
                parent_id=ch.parent_id,
                child_id=ch.id,
                club_id=chosen_club.id,
                total_lessons=lessons_pkg,
                remaining_lessons=random.randint(0, lessons_pkg),
                price=cost,
                purchased_at=p_date,
                expires_at=exp_date,
                is_active=(exp_date > datetime(2026, 11, 1))
            )
            db.session.add(sub)
            db.session.flush()
            subscriptions_pool.append(sub)

            pay = Payment(
                subscription_id=sub.id,
                payer_id=ch.parent_id,
                amount=cost,
                status='paid',
                created_at=p_date
            )
            pay.transaction_ref = f"TX-KIDS-2026-{secrets.token_hex(6).upper()}"
            db.session.add(pay)

        db.session.commit()

        print("📈 Генерация 5000+ записей журнала посещений (Enrollment) строго за 2026 год...")
        enrollments_to_insert = []
        statuses = ['attended', 'attended', 'attended', 'scheduled', 'missed', 'cancelled']
        hours = [10, 12, 15, 16, 18]

        # Генерируем ровно 5200 записей за 2026 год
        for _ in range(5200):
            ch = random.choice(children_pool)
            cl = random.choice(clubs_pool)
            
            # Дата строго с 10 января 2026 по 25 декабря 2026
            dt = fake.date_time_between(
                start_date=datetime(2026, 1, 10, 9, 0),
                end_date=datetime(2026, 12, 25, 19, 0)
            )
            lesson_dt = dt.replace(hour=random.choice(hours), minute=0, second=0)

            # Статус в зависимости от даты
            if lesson_dt > datetime(2026, 11, 23):
                stat = 'scheduled'
            else:
                stat = random.choices(['attended', 'missed', 'cancelled'], weights=[0.85, 0.10, 0.05])[0]

            comment = None
            if stat == 'attended' and random.random() < 0.25:
                comment = random.choice([
                    "Отлично справился со сборкой механизма передачи!",
                    "Активно работал на занятии, аккуратно расписал глиняное изделие.",
                    "Решил сложный шахматный этюд на мат в три хода.",
                    "Прекрасное чувство ритма и интонирование.",
                    "Собрал модель моста, выдержавшего нагрузочный тест!"
                ])

            enrollments_to_insert.append({
                'club_id': cl.id,
                'child_id': ch.id,
                'subscription_id': None,
                'lesson_date': lesson_dt,
                'status': stat,
                'teacher_comment': comment,
                'created_at': lesson_dt - timedelta(days=random.randint(1, 5))
            })

        # Пакетная вставка для высокой производительности
        db.session.bulk_insert_mappings(Enrollment, enrollments_to_insert)
        db.session.commit()
        print(f"✅ Успешно добавлено {len(enrollments_to_insert)} записей посещений за 2026 год!")

        print("🏺 Генерация детских поделок для галереи (публичные и приватные)...")
        craft_samples = [
            ("Марсоход «Curiosity Junior»", "Собран из деталей Lego WeDo 2.0. Оснащен датчиком расстояния и электромотором.", True, "марсоход.jpg"),
            ("Ваза с весенними цветами", "Гончарная глина, ручная формовка на круге, ангобная роспись и глазурь.", True, "ваза.jpg"),
            ("Шахматный конь из дуба", "Ручная резьба по дереву на столярном мастер-классе.", True, "конь.jpg"),
            ("Акварельный закат над морем", "Многослойная лессировка акварелью по сырой хлопковой бумаге.", True, "закат.jpg"),
            ("Пластилиновый мультфильм «Космонавт»", "Покадровая stop-motion анимация, фигурки слеплены вручную.", True, "комонавт.jpg"),
            ("Деревянный скворечник для синиц", "Собран из экологичной сосны, покрыт натуральным льняным маслом.", True, "скворечник.jpg"),
            ("Робот-сортировщик деталей", "Проект по автоматизации с цветным сенсором и захватом манипулятора.", True, "робот.jpg"),
            ("Чайная чашка «Солнышко»", "Гончарное ремесло, обжиг при 1050 градусах, яркая пищевая глазурь.", True, "чашка.jpg"),
            ("Приватный семейный рисунок (черновик)", "Эскиз портрета мамы к 8 марта (доступен только родителю).", False, "мама.jpg"),
            ("Тестовая сборка механического захвата", "Лабораторная конструкция без согласия на публикацию.", False, "робот.jpg")
        ]

        for idx, (title, desc, is_public, asset_name) in enumerate(craft_samples):
            ch = children_pool[idx % len(children_pool)]
            cl = clubs_pool[idx % len(clubs_pool)]
            fn = f"craft_{idx+1}_{secrets.token_hex(4)}.jpg"
            
            src_asset = os.path.join(assets_dir, asset_name)
            dest_file = os.path.join(crafts_dir, fn)
            if os.path.exists(src_asset):
                shutil.copy2(src_asset, dest_file)
            else:
                create_placeholder_image(dest_file, title)

            cr = Craft(
                child_id=ch.id,
                club_id=cl.id,
                title=title,
                description=desc,
                filename=fn,
                is_public_consent=is_public,
                created_at=datetime(2026, random.randint(2, 10), random.randint(1, 28))
            )
            db.session.add(cr)

        db.session.commit()

        print("💬 Генерация отзывов родителей...")
        reviews_data = [
            ("Ребенок в восторге от робототехники! За три месяца собрал уже несколько действующих моделей. Отдельное спасибо Дмитрию Павловичу за чуткий подход к детям.", 5),
            ("Замечательная гончарная мастерская! У нас дома теперь целая выставка глиняных чашек и вазочек, сделанных дочкой. Чисто, безопасно, очень уютно.", 5),
            ("Ходим на шахматы второй год. Заметно улучшилась концентрация внимания и усидчивость в школе. Преподаватель объясняет очень наглядно и доступно.", 5),
            ("Отличный развивающий центр. Нравится, что все контакты и фото детей защищены, в галерею работы выкладывают только с нашего согласия.", 5),
            ("Хорошие курсы подготовки к школе. Дочка научилась бегло читать и с удовольствием решает логические задачки.", 4)
        ]

        for rev_text, r_rating in reviews_data:
            rev = Review(
                club_id=random.choice(clubs_pool).id,
                parent_id=parent1.id,
                rating=r_rating,
                comment=rev_text,
                created_at=datetime(2026, random.randint(3, 10), random.randint(1, 28))
            )
            db.session.add(rev)

        print("🛡️ Формирование журнала аудита безопасности...")
        audit_records = [
            (owner.id, "SYSTEM_INIT", "Database tables and security encryption keys initialized"),
            (admin.id, "ADMIN_LOGIN", "Admin authenticated via HTTPS"),
            (parent1.id, "USER_LOGIN", "Parent1 logged in; 5-min session token generated"),
            (parent1.id, "VIEW_CHILD_PHOTO", "Parent viewed photo of own child #1 (Access Granted)"),
            (parent2.id, "IDOR_PREVENTED", "Parent2 attempted access to child #1 photo (403 Forbidden recorded)"),
            (admin.id, "VIEW_PARENT_CONTACT_FULL", "Admin viewed contact phone under 152-FZ verification protocol")
        ]

        for u_id, act, det in audit_records:
            log_entry = AuditLog(
                user_id=u_id,
                action=act,
                ip_address='127.0.0.1',
                user_agent='Mozilla/5.0 (Seeder/2026)',
                details=det,
                created_at=datetime(2026, 1, 15)
            )
            db.session.add(log_entry)
        db.session.commit()

        print("\n🎉 БАЗА ДАННЫХ УСПЕШНО НАПОЛНЕНА ТЕСТОВЫМИ ДАННЫМИ!")
        print(f"Пользователей: {User.query.count()}")
        print(f"Кружков: {Club.query.count()}")
        print(f"Детей: {Child.query.count()}")
        print(f"Абонементов: {Subscription.query.count()}")
        print(f"Записей в журнале посещений (Enrollment): {Enrollment.query.count()} (СТРОГО 2026 ГОД)")
        print(f"Поделок в галерее: {Craft.query.count()}")
        print(f"Отзывов: {Review.query.count()}")
        print(f"Записей аудита: {AuditLog.query.count()}")


if __name__ == '__main__':
    seed_database()
