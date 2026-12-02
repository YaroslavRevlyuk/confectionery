import os
import hashlib
import hmac
import base64
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash
import psycopg
from psycopg.rows import dict_row
from dotenv import load_dotenv
from decimal import Decimal
from psycopg import errors

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", "dev_secret_key")


def get_db_connection():
    return psycopg.connect(
        host=os.getenv("DB_HOST"),
        port=os.getenv("DB_PORT"),
        dbname=os.getenv("DB_NAME"),
        user=os.getenv("DB_USER"),
        password=os.getenv("DB_PASSWORD"),
        row_factory=dict_row,
    )


def verify_pbkdf2_password(plain_password: str, stored_hash: str) -> bool:
    """Проверяет пароль по хэшу формата $pbkdf2-sha256$rounds$salt$hash"""
    if not stored_hash or not stored_hash.startswith("$pbkdf2-sha256$"):
        return False
    try:
        _, _, rounds_str, salt_b64, hash_b64 = stored_hash.split("$")
        rounds = int(rounds_str)
        salt = base64.b64decode(salt_b64)
        expected_hash = base64.b64decode(hash_b64)
        derived_hash = hashlib.pbkdf2_hmac(
            "sha256", plain_password.encode("utf-8"), salt, rounds
        )
        return hmac.compare_digest(derived_hash, expected_hash)
    except Exception:
        return False

def hash_pbkdf2_password(plain_password: str) -> str:
    """Генерирует хэш формата $pbkdf2-sha256$rounds$salt$hash"""
    salt = os.urandom(16)
    rounds = 100000
    dk = hashlib.pbkdf2_hmac("sha256", plain_password.encode("utf-8"), salt, rounds)
    return f"$pbkdf2-sha256${rounds}${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"

def login_required(f):
    """Декоратор: пускает на страницу только авторизованных сотрудников"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated_function


@app.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect(url_for("index"))

    if request.method == "POST":
        login_input = request.form.get("login", "").strip()
        password_input = request.form.get("password", "")

        conn = get_db_connection()
        with conn.cursor() as cur:
            # Ищем сотрудника по телефону или email вместе с названием должности
            cur.execute("""
                SELECT e.id, e.full_name, e.password, e.position_id, p.name AS position_name
                FROM employees e
                JOIN positions p ON e.position_id = p.id
                WHERE e.phone = %s OR e.email = %s
            """, (login_input, login_input))
            user = cur.fetchone()
        conn.close()

        if user and verify_pbkdf2_password(password_input, user["password"]):
            # Сохраняем данные сотрудника в сессию
            session["user_id"] = user["id"]
            session["user_name"] = user["full_name"]
            session["position_id"] = user["position_id"]
            session["position_name"] = user["position_name"]
            # Считаем Менеджера (id=3) администратором системы
            session["is_admin"] = (user["position_id"] == 3)
            return redirect(url_for("index"))
        else:
            flash("Неверный логин (телефон/email) или пароль", "error")

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def index():
    conn = get_db_connection()
    with conn.cursor() as cur:
        if session.get("is_admin"):
            # Администратор (Менеджер) видит ВСЕ заказы
            cur.execute("""
                SELECT 
                    o.id,
                    c.full_name AS customer_name,
                    c.phone AS customer_phone,
                    o.created_at,
                    o.due_date,
                    o.status,
                    o.prepayment,
                    o.payment,
                    (o.prepayment + o.payment) AS total_amount,
                    COALESCE(STRING_AGG(DISTINCT e.full_name, ', '), 'Не назначены') AS employees
                FROM orders o
                JOIN customers c ON o.customer_id = c.id
                LEFT JOIN employee_orders eo ON o.id = eo.order_id
                LEFT JOIN employees e ON eo.employee_id = e.id
                GROUP BY o.id, c.full_name, c.phone
                ORDER BY o.due_date ASC;
            """)
        else:
            # Обычный сотрудник видит ТОЛЬКО свои назначенные заказы
            cur.execute("""
                SELECT 
                    o.id,
                    c.full_name AS customer_name,
                    c.phone AS customer_phone,
                    o.created_at,
                    o.due_date,
                    o.status,
                    o.prepayment,
                    o.payment,
                    (o.prepayment + o.payment) AS total_amount,
                    COALESCE(STRING_AGG(DISTINCT e.full_name, ', '), 'Не назначены') AS employees
                FROM orders o
                JOIN customers c ON o.customer_id = c.id
                JOIN employee_orders eo_filter ON o.id = eo_filter.order_id AND eo_filter.employee_id = %s
                LEFT JOIN employee_orders eo ON o.id = eo.order_id
                LEFT JOIN employees e ON eo.employee_id = e.id
                GROUP BY o.id, c.full_name, c.phone
                ORDER BY o.due_date ASC;
            """, (session["user_id"],))
        orders = cur.fetchall()
    conn.close()
    return render_template("index.html", orders=orders)

@app.route("/order/<int:order_id>", methods=["GET", "POST"])
@login_required
def order_detail(order_id):
    conn = get_db_connection()
    with conn.cursor() as cur:
        # 1. Проверяем права доступа, если пользователь не администратор
        if not session.get("is_admin"):
            cur.execute(
                "SELECT 1 FROM employee_orders WHERE order_id = %s AND employee_id = %s",
                (order_id, session["user_id"]),
            )
            if not cur.fetchone():
                conn.close()
                flash("У вас нет доступа к этому заказу", "error")
                return redirect(url_for("index"))

        # 2. Обработка смены статуса (POST-запрос)
        if request.method == "POST":
            new_status = request.form.get("status")
            allowed_statuses = ("New", "InProgress", "Ready", "Completed", "Cancelled")
            if new_status in allowed_statuses:
                cur.execute(
                    "UPDATE orders SET status = %s WHERE id = %s",
                    (new_status, order_id),
                )
                conn.commit()
                flash("Статус заказа обновлён", "success")
                conn.close()
                return redirect(url_for("order_detail", order_id=order_id))

        # 3. Загружаем основную информацию о заказе и клиенте
        cur.execute("""
            SELECT 
                o.*,
                c.full_name AS customer_name,
                c.phone AS customer_phone,
                c.address AS customer_address,
                (o.prepayment + o.payment) AS total_amount,
                COALESCE(STRING_AGG(DISTINCT e.full_name, ', '), 'Не назначены') AS employees
            FROM orders o
            JOIN customers c ON o.customer_id = c.id
            LEFT JOIN employee_orders eo ON o.id = eo.order_id
            LEFT JOIN employees e ON eo.employee_id = e.id
            WHERE o.id = %s
            GROUP BY o.id, c.full_name, c.phone, c.address
        """, (order_id,))
        order = cur.fetchone()

        if not order:
            conn.close()
            flash("Заказ не найден", "error")
            return redirect(url_for("index"))

        # 4. Загружаем позиции товаров в заказе (order_items)
        cur.execute("""
            SELECT 
                oi.id,
                p.name AS product_name,
                p.weight,
                oi.quantity,
                oi.unit_price,
                (oi.quantity * oi.unit_price) AS subtotal
            FROM order_items oi
            JOIN products p ON oi.product_id = p.id
            WHERE oi.order_id = %s
            ORDER BY oi.id ASC
        """, (order_id,))
        items = cur.fetchall()

    conn.close()
    return render_template("order_detail.html", order=order, items=items)

def admin_required(f):
    """Декоратор: пускает на страницу только администратора"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get("is_admin"):
            flash("Доступ разрешён только администратору", "error")
            return redirect(url_for("index"))
        return f(*args, **kwargs)
    return decorated_function

@app.route("/order/new", methods=["GET", "POST"])
@login_required
@admin_required
def create_order():
    conn = get_db_connection()

    if request.method == "POST":
        customer_id = request.form.get("customer_id")
        due_date = request.form.get("due_date")
        prepayment = Decimal(request.form.get("prepayment") or "0")
        employee_ids = request.form.getlist("employee_ids")
        product_ids = request.form.getlist("product_id[]")
        quantities = request.form.getlist("quantity[]")

        # Группируем одинаковые товары, чтобы не нарушить UNIQUE (order_id, product_id)
        items_map = {}
        for pid, qty in zip(product_ids, quantities):
            if pid and qty and int(qty) > 0:
                pid_int = int(pid)
                items_map[pid_int] = items_map.get(pid_int, 0) + int(qty)

        if not items_map:
            flash("Добавьте хотя бы одно изделие в заказ", "error")
            conn.close()
            return redirect(url_for("create_order"))

        try:
            with conn.cursor() as cur:
                # 1. Получаем актуальные цены выбранных изделий из БД
                cur.execute(
                    "SELECT id, price FROM products WHERE id = ANY(%s)",
                    (list(items_map.keys()),),
                )
                prices = {row["id"]: row["price"] for row in cur.fetchall()}

                # 2. Считаем итоговую стоимость и остаток к оплате
                total_amount = sum(prices[pid] * qty for pid, qty in items_map.items())
                if prepayment > total_amount:
                    flash("Предоплата не может превышать итоговую сумму заказа", "error")
                    conn.close()
                    return redirect(url_for("create_order"))

                payment = total_amount - prepayment

                # 3. Создаём сам заказ и получаем его новый ID
                cur.execute("""
                    INSERT INTO orders (customer_id, due_date, status, prepayment, payment)
                    VALUES (%s, %s, 'New', %s, %s)
                    RETURNING id
                """, (customer_id, due_date, prepayment, payment))
                new_order_id = cur.fetchone()["id"]

                # 4. Сохраняем позиции заказа
                for pid, qty in items_map.items():
                    cur.execute("""
                        INSERT INTO order_items (order_id, product_id, quantity, unit_price)
                        VALUES (%s, %s, %s, %s)
                    """, (new_order_id, pid, qty, prices[pid]))

                # 5. Прикрепляем выбранных сотрудников
                for emp_id in set(employee_ids):
                    cur.execute("""
                        INSERT INTO employee_orders (employee_id, order_id)
                        VALUES (%s, %s)
                    """, (int(emp_id), new_order_id))

            conn.commit()
            conn.close()
            flash(f"Заказ #{new_order_id} успешно создан!", "success")
            return redirect(url_for("order_detail", order_id=new_order_id))

        except Exception as e:
            conn.rollback()
            conn.close()
            flash(f"Ошибка при сохранении заказа: {e}", "error")
            return redirect(url_for("create_order"))

    # GET-запрос: загружаем списки для выпадающих меню формы
    with conn.cursor() as cur:
        cur.execute("SELECT id, full_name, phone FROM customers ORDER BY full_name")
        customers = cur.fetchall()

        cur.execute("""
            SELECT e.id, e.full_name, p.name AS position_name
            FROM employees e
            JOIN positions p ON e.position_id = p.id
            ORDER BY e.full_name
        """)
        employees = cur.fetchall()

        cur.execute("SELECT id, name, weight, price FROM products ORDER BY name")
        products = cur.fetchall()

    conn.close()
    return render_template(
        "order_create.html",
        customers=customers,
        employees=employees,
        products=products,
    )
@app.route("/customers")
@login_required
def customers_list():
    conn = get_db_connection()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT 
                c.*,
                COUNT(o.id) AS orders_count
            FROM customers c
            LEFT JOIN orders o ON c.id = o.customer_id
            GROUP BY c.id
            ORDER BY c.id ASC
        """)
        customers = cur.fetchall()
    conn.close()
    return render_template("customers.html", customers=customers)


@app.route("/customers/add", methods=["POST"])
@login_required
@admin_required
def customer_add():
    full_name = request.form.get("full_name", "").strip()
    phone = request.form.get("phone", "").strip()
    email = request.form.get("email", "").strip() or None
    address = request.form.get("address", "").strip() or None

    if not full_name or not phone:
        flash("ФИО и телефон обязательны для заполнения", "error")
        return redirect(url_for("customers_list"))

    conn = get_db_connection()
    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO customers (full_name, phone, email, address)
            VALUES (%s, %s, %s, %s)
        """, (full_name, phone, email, address))
    conn.commit()
    conn.close()
    flash("Клиент успешно добавлен", "success")
    return redirect(url_for("customers_list"))


@app.route("/customers/<int:customer_id>/edit", methods=["GET", "POST"])
@login_required
@admin_required
def customer_edit(customer_id):
    conn = get_db_connection()
    with conn.cursor() as cur:
        if request.method == "POST":
            full_name = request.form.get("full_name", "").strip()
            phone = request.form.get("phone", "").strip()
            email = request.form.get("email", "").strip() or None
            address = request.form.get("address", "").strip() or None

            if not full_name or not phone:
                flash("ФИО и телефон обязательны", "error")
                conn.close()
                return redirect(url_for("customer_edit", customer_id=customer_id))

            cur.execute("""
                UPDATE customers
                SET full_name = %s, phone = %s, email = %s, address = %s
                WHERE id = %s
            """, (full_name, phone, email, address, customer_id))
            conn.commit()
            conn.close()
            flash("Данные клиента обновлены", "success")
            return redirect(url_for("customers_list"))

        cur.execute("SELECT * FROM customers WHERE id = %s", (customer_id,))
        customer = cur.fetchone()

    conn.close()
    if not customer:
        flash("Клиент не найден", "error")
        return redirect(url_for("customers_list"))

    return render_template("customer_edit.html", customer=customer)


@app.route("/customers/<int:customer_id>/delete", methods=["POST"])
@login_required
@admin_required
def customer_delete(customer_id):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM customers WHERE id = %s", (customer_id,))
        conn.commit()
        flash("Клиент удалён", "success")
    except errors.ForeignKeyViolation:
        conn.rollback()
        flash("Нельзя удалить клиента, так как у него есть оформленные заказы", "error")
    finally:
        conn.close()
    return redirect(url_for("customers_list"))

@app.route("/products")
@login_required
def products_list():
    conn = get_db_connection()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT 
                p.*,
                c.name AS category_name
            FROM products p
            JOIN categories c ON p.category_id = c.id
            ORDER BY c.name ASC, p.name ASC
        """)
        products = cur.fetchall()

        cur.execute("""
            SELECT 
                c.*,
                COUNT(p.id) AS products_count
            FROM categories c
            LEFT JOIN products p ON c.id = p.category_id
            GROUP BY c.id
            ORDER BY c.name ASC
        """)
        categories = cur.fetchall()
    conn.close()
    return render_template("products.html", products=products, categories=categories)


@app.route("/categories/add", methods=["POST"])
@login_required
@admin_required
def category_add():
    name = request.form.get("name", "").strip()
    if not name:
        flash("Введите название категории", "error")
        return redirect(url_for("products_list"))

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("INSERT INTO categories (name) VALUES (%s)", (name,))
        conn.commit()
        flash("Категория добавлена", "success")
    except errors.UniqueViolation:
        conn.rollback()
        flash("Такая категория уже существует", "error")
    finally:
        conn.close()
    return redirect(url_for("products_list"))


@app.route("/categories/<int:category_id>/delete", methods=["POST"])
@login_required
@admin_required
def category_delete(category_id):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM categories WHERE id = %s", (category_id,))
        conn.commit()
        flash("Категория удалена", "success")
    except errors.ForeignKeyViolation:
        conn.rollback()
        flash("Нельзя удалить категорию, к которой привязаны изделия", "error")
    finally:
        conn.close()
    return redirect(url_for("products_list"))


@app.route("/products/add", methods=["POST"])
@login_required
@admin_required
def product_add():
    name = request.form.get("name", "").strip()
    category_id = request.form.get("category_id")
    quantity = int(request.form.get("quantity") or 0)
    weight = int(request.form.get("weight") or 0)
    price = Decimal(request.form.get("price") or "0")
    comment = request.form.get("comment", "").strip() or None

    if not name or not category_id or weight <= 0 or price < 0 or quantity < 0:
        flash("Проверьте корректность данных (вес должен быть > 0, цена и кол-во >= 0)", "error")
        return redirect(url_for("products_list"))

    conn = get_db_connection()
    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO products (name, category_id, quantity, weight, price, comment)
            VALUES (%s, %s, %s, %s, %s, %s)
        """, (name, category_id, quantity, weight, price, comment))
    conn.commit()
    conn.close()
    flash("Изделие добавлено в каталог", "success")
    return redirect(url_for("products_list"))


@app.route("/products/<int:product_id>/edit", methods=["GET", "POST"])
@login_required
@admin_required
def product_edit(product_id):
    conn = get_db_connection()
    with conn.cursor() as cur:
        if request.method == "POST":
            name = request.form.get("name", "").strip()
            category_id = request.form.get("category_id")
            quantity = int(request.form.get("quantity") or 0)
            weight = int(request.form.get("weight") or 0)
            price = Decimal(request.form.get("price") or "0")
            comment = request.form.get("comment", "").strip() or None

            if not name or not category_id or weight <= 0 or price < 0 or quantity < 0:
                flash("Проверьте корректность данных", "error")
                conn.close()
                return redirect(url_for("product_edit", product_id=product_id))

            cur.execute("""
                UPDATE products
                SET name = %s, category_id = %s, quantity = %s, weight = %s, price = %s, comment = %s
                WHERE id = %s
            """, (name, category_id, quantity, weight, price, comment, product_id))
            conn.commit()
            conn.close()
            flash("Изделие обновлено", "success")
            return redirect(url_for("products_list"))

        cur.execute("SELECT * FROM products WHERE id = %s", (product_id,))
        product = cur.fetchone()
        cur.execute("SELECT * FROM categories ORDER BY name ASC")
        categories = cur.fetchall()

    conn.close()
    if not product:
        flash("Изделие не найдено", "error")
        return redirect(url_for("products_list"))

    return render_template("product_edit.html", product=product, categories=categories)

@app.route("/products/<int:product_id>/delete", methods=["POST"])
@login_required
@admin_required
def product_delete(product_id):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM products WHERE id = %s", (product_id,))
        conn.commit()
        flash("Изделие удалено из каталога", "success")
    except errors.ForeignKeyViolation:
        conn.rollback()
        flash("Нельзя удалить изделие, так как оно уже используется в заказах", "error")
    finally:
        conn.close()
    return redirect(url_for("products_list"))

@app.route("/order/<int:order_id>/edit", methods=["GET", "POST"])
@login_required
@admin_required
def order_edit(order_id):
    conn = get_db_connection()

    if request.method == "POST":
        customer_id = request.form.get("customer_id")
        due_date = request.form.get("due_date")
        status = request.form.get("status")
        prepayment = Decimal(request.form.get("prepayment") or "0")
        employee_ids = request.form.getlist("employee_ids")
        product_ids = request.form.getlist("product_id[]")
        quantities = request.form.getlist("quantity[]")

        items_map = {}
        for pid, qty in zip(product_ids, quantities):
            if pid and qty and int(qty) > 0:
                pid_int = int(pid)
                items_map[pid_int] = items_map.get(pid_int, 0) + int(qty)

        if not items_map:
            flash("В заказе должна остаться хотя бы одна позиция", "error")
            conn.close()
            return redirect(url_for("order_edit", order_id=order_id))

        try:
            with conn.cursor() as cur:
                # 1. Получаем актуальные цены изделий
                cur.execute(
                    "SELECT id, price FROM products WHERE id = ANY(%s)",
                    (list(items_map.keys()),),
                )
                prices = {row["id"]: row["price"] for row in cur.fetchall()}

                total_amount = sum(prices[pid] * qty for pid, qty in items_map.items())
                if prepayment > total_amount:
                    flash("Предоплата не может превышать итоговую сумму заказа", "error")
                    conn.close()
                    return redirect(url_for("order_edit", order_id=order_id))

                payment = total_amount - prepayment

                # 2. Обновляем шапку заказа
                cur.execute("""
                    UPDATE orders
                    SET customer_id = %s, due_date = %s, status = %s, prepayment = %s, payment = %s
                    WHERE id = %s
                """, (customer_id, due_date, status, prepayment, payment, order_id))

                # 3. Перезаписываем состав заказа
                cur.execute("DELETE FROM order_items WHERE order_id = %s", (order_id,))
                for pid, qty in items_map.items():
                    cur.execute("""
                        INSERT INTO order_items (order_id, product_id, quantity, unit_price)
                        VALUES (%s, %s, %s, %s)
                    """, (order_id, pid, qty, prices[pid]))

                # 4. Перезаписываем назначенных сотрудников
                cur.execute("DELETE FROM employee_orders WHERE order_id = %s", (order_id,))
                for emp_id in set(employee_ids):
                    cur.execute("""
                        INSERT INTO employee_orders (employee_id, order_id)
                        VALUES (%s, %s)
                    """, (int(emp_id), order_id))

            conn.commit()
            conn.close()
            flash(f"Заказ #{order_id} обновлён", "success")
            return redirect(url_for("order_detail", order_id=order_id))

        except Exception as e:
            conn.rollback()
            conn.close()
            flash(f"Ошибка при обновлении заказа: {e}", "error")
            return redirect(url_for("order_edit", order_id=order_id))

    # GET-запрос: загружаем текущие данные заказа и справочники
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM orders WHERE id = %s", (order_id,))
        order = cur.fetchone()
        if not order:
            conn.close()
            flash("Заказ не найден", "error")
            return redirect(url_for("index"))

        cur.execute("SELECT * FROM order_items WHERE order_id = %s ORDER BY id ASC", (order_id,))
        order_items = cur.fetchall()

        cur.execute("SELECT employee_id FROM employee_orders WHERE order_id = %s", (order_id,))
        assigned_employee_ids = [row["employee_id"] for row in cur.fetchall()]

        cur.execute("SELECT id, full_name, phone FROM customers ORDER BY full_name")
        customers = cur.fetchall()

        cur.execute("""
            SELECT e.id, e.full_name, p.name AS position_name
            FROM employees e
            JOIN positions p ON e.position_id = p.id
            ORDER BY e.full_name
        """)
        employees = cur.fetchall()

        cur.execute("SELECT id, name, weight, price FROM products ORDER BY name")
        products = cur.fetchall()

    conn.close()
    return render_template(
        "order_edit.html",
        order=order,
        order_items=order_items,
        assigned_employee_ids=assigned_employee_ids,
        customers=customers,
        employees=employees,
        products=products,
    )


@app.route("/order/<int:order_id>/delete", methods=["POST"])
@login_required
@admin_required
def order_delete(order_id):
    conn = get_db_connection()
    with conn.cursor() as cur:
        cur.execute("DELETE FROM orders WHERE id = %s", (order_id,))
    conn.commit()
    conn.close()
    flash(f"Заказ #{order_id} удалён", "success")
    return redirect(url_for("index"))
@app.route("/employees")
@login_required
@admin_required
def employees_list():
    conn = get_db_connection()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT 
                e.id, e.full_name, e.phone, e.email, e.address,
                p.name AS position_name,
                COUNT(eo.order_id) AS orders_count
            FROM employees e
            JOIN positions p ON e.position_id = p.id
            LEFT JOIN employee_orders eo ON e.id = eo.employee_id
            GROUP BY e.id, p.name
            ORDER BY e.id ASC
        """)
        employees = cur.fetchall()

        cur.execute("SELECT * FROM positions ORDER BY id ASC")
        positions = cur.fetchall()
    conn.close()
    return render_template("employees.html", employees=employees, positions=positions)


@app.route("/positions/add", methods=["POST"])
@login_required
@admin_required
def position_add():
    name = request.form.get("name", "").strip()
    duty = request.form.get("duty", "").strip() or None
    if not name:
        flash("Введите название должности", "error")
        return redirect(url_for("employees_list"))

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("INSERT INTO positions (name, duty) VALUES (%s, %s)", (name, duty))
        conn.commit()
        flash("Должность добавлена", "success")
    except errors.UniqueViolation:
        conn.rollback()
        flash("Такая должность уже существует", "error")
    finally:
        conn.close()
    return redirect(url_for("employees_list"))


@app.route("/employees/add", methods=["POST"])
@login_required
@admin_required
def employee_add():
    full_name = request.form.get("full_name", "").strip()
    phone = request.form.get("phone", "").strip()
    email = request.form.get("email", "").strip() or None
    address = request.form.get("address", "").strip() or None
    position_id = request.form.get("position_id")
    password = request.form.get("password", "").strip()

    if not full_name or not phone or not position_id or not password:
        flash("ФИО, телефон, должность и пароль обязательны", "error")
        return redirect(url_for("employees_list"))

    password_hash = hash_pbkdf2_password(password)

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO employees (full_name, phone, email, address, position_id, password)
                VALUES (%s, %s, %s, %s, %s, %s)
            """, (full_name, phone, email, address, position_id, password_hash))
        conn.commit()
        flash("Сотрудник успешно добавлен", "success")
    except errors.UniqueViolation:
        conn.rollback()
        flash("Сотрудник с таким телефоном или email уже существует", "error")
    finally:
        conn.close()
    return redirect(url_for("employees_list"))


@app.route("/employees/<int:emp_id>/edit", methods=["GET", "POST"])
@login_required
@admin_required
def employee_edit(emp_id):
    conn = get_db_connection()
    with conn.cursor() as cur:
        if request.method == "POST":
            full_name = request.form.get("full_name", "").strip()
            phone = request.form.get("phone", "").strip()
            email = request.form.get("email", "").strip() or None
            address = request.form.get("address", "").strip() or None
            position_id = request.form.get("position_id")
            new_password = request.form.get("password", "").strip()

            if not full_name or not phone or not position_id:
                flash("ФИО, телефон и должность обязательны", "error")
                conn.close()
                return redirect(url_for("employee_edit", emp_id=emp_id))

            try:
                if new_password:
                    password_hash = hash_pbkdf2_password(new_password)
                    cur.execute("""
                        UPDATE employees
                        SET full_name = %s, phone = %s, email = %s, address = %s, position_id = %s, password = %s
                        WHERE id = %s
                    """, (full_name, phone, email, address, position_id, password_hash, emp_id))
                else:
                    cur.execute("""
                        UPDATE employees
                        SET full_name = %s, phone = %s, email = %s, address = %s, position_id = %s
                        WHERE id = %s
                    """, (full_name, phone, email, address, position_id, emp_id))
                conn.commit()
                conn.close()
                flash("Данные сотрудника обновлены", "success")
                return redirect(url_for("employees_list"))
            except errors.UniqueViolation:
                conn.rollback()
                conn.close()
                flash("Телефон или email уже занят другим сотрудником", "error")
                return redirect(url_for("employee_edit", emp_id=emp_id))

        cur.execute("SELECT * FROM employees WHERE id = %s", (emp_id,))
        employee = cur.fetchone()
        cur.execute("SELECT * FROM positions ORDER BY id ASC")
        positions = cur.fetchall()

    conn.close()
    if not employee:
        flash("Сотрудник не найден", "error")
        return redirect(url_for("employees_list"))

    return render_template("employee_edit.html", employee=employee, positions=positions)


@app.route("/employees/<int:emp_id>/delete", methods=["POST"])
@login_required
@admin_required
def employee_delete(emp_id):
    if emp_id == session.get("user_id"):
        flash("Нельзя удалить свою собственную учётную запись", "error")
        return redirect(url_for("employees_list"))

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM employees WHERE id = %s", (emp_id,))
        conn.commit()
        flash("Сотрудник удалён", "success")
    except errors.ForeignKeyViolation:
        conn.rollback()
        flash("Нельзя удалить сотрудника, так как он назначен на заказы", "error")
    finally:
        conn.close()
    return redirect(url_for("employees_list"))

if __name__ == "__main__":
    app.run(debug=True)