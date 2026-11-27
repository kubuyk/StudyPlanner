import json
import os
from datetime import datetime, date
from functools import wraps

import redis
from bson import ObjectId
from dotenv import load_dotenv
from flask import Flask, flash, redirect, render_template, request, url_for
from flask_login import (
    LoginManager, UserMixin, current_user, login_required,
    login_user, logout_user
)
from flask_session import Session
from flask_sqlalchemy import SQLAlchemy
from pymongo import MongoClient
from werkzeug.security import check_password_hash, generate_password_hash

load_dotenv()

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
os.makedirs(INSTANCE_DIR, exist_ok=True)

app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "change-this-secret-key-for-local-development")
app.config["SQLALCHEMY_DATABASE_URI"] = os.getenv(
    "SQLALCHEMY_DATABASE_URI",
    "sqlite:///" + os.path.join(INSTANCE_DIR, "studyplanner.db")
)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")

redis_client = redis.Redis.from_url(
    REDIS_URL,
    decode_responses=False
)

REDIS_AVAILABLE = False

try:
    redis_client.ping()
    REDIS_AVAILABLE = True

    app.config["SESSION_TYPE"] = "redis"
    app.config["SESSION_REDIS"] = redis_client

    print("Redis підключено: сесії зберігаються в Redis.")
    print("Redis decode_responses:", redis_client.get_connection_kwargs().get("decode_responses"))

except redis.RedisError as e:
    app.config["SESSION_TYPE"] = "filesystem"
    app.config["SESSION_FILE_DIR"] = os.path.join(
        INSTANCE_DIR, "flask_session"
    )
    print("Redis недоступний:", e)

app.config["SESSION_PERMANENT"] = False
app.config["SESSION_USE_SIGNER"] = True
Session(app)

db = SQLAlchemy(app)

login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message = "Увійдіть, щоб переглянути цю сторінку."
login_manager.login_message_category = "warning"

MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017/")
MONGO_DB_NAME = os.getenv("MONGO_DB_NAME", "studyplanner")
mongo_client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=2000)
mongo_db = mongo_client[MONGO_DB_NAME]


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    tasks = db.relationship("Task", backref="owner", lazy=True, cascade="all, delete-orphan")

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class Task(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(160), nullable=False)
    description = db.Column(db.Text, default="")
    due_date = db.Column(db.Date, nullable=True)
    status = db.Column(db.String(20), default="new", nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


def mongo_is_available():
    try:
        mongo_client.admin.command("ping")
        return True
    except Exception:
        return False


def log_activity(user_id, action, details=""):
    """Write activity history to MongoDB."""
    if not mongo_is_available():
        return
    mongo_db.activities.insert_one({
        "user_id": int(user_id),
        "action": action,
        "details": details,
        "created_at": datetime.utcnow()
    })


def invalidate_dashboard_cache(user_id):
    if REDIS_AVAILABLE:
        try:
            redis_client.delete(f"dashboard_stats:{user_id}")
        except redis.RedisError:
            pass


def get_dashboard_stats(user_id):
    cache_key = f"dashboard_stats:{user_id}"
    if REDIS_AVAILABLE:
        try:
            cached = redis_client.get(cache_key)
            if cached:
                return json.loads(cached)
        except redis.RedisError:
            pass

    tasks = Task.query.filter_by(user_id=user_id).all()
    stats = {
        "total": len(tasks),
        "new": sum(1 for task in tasks if task.status == "new"),
        "in_progress": sum(1 for task in tasks if task.status == "in_progress"),
        "done": sum(1 for task in tasks if task.status == "done"),
    }

    if REDIS_AVAILABLE:
        try:
            redis_client.setex(cache_key, 30, json.dumps(stats))
        except redis.RedisError:
            pass
    return stats


@app.context_processor
def inject_service_status():
    return {
        "redis_available": REDIS_AVAILABLE,
        "mongo_available": mongo_is_available()
    }


@app.route("/")
def index():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not name or not email or not password:
            flash("Заповніть усі поля.", "danger")
        elif len(password) < 6:
            flash("Пароль має містити щонайменше 6 символів.", "danger")
        elif User.query.filter_by(email=email).first():
            flash("Користувач із такою електронною поштою вже існує.", "danger")
        else:
            user = User(name=name, email=email)
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            login_user(user)
            log_activity(user.id, "register", "Створено обліковий запис")
            flash("Реєстрація успішна. Вітаємо у StudyPlanner!", "success")
            return redirect(url_for("dashboard"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        user = User.query.filter_by(email=email).first()

        if user and user.check_password(password):
            login_user(user)
            log_activity(user.id, "login", "Вхід у систему")
            return redirect(url_for("dashboard"))

        flash("Неправильна електронна пошта або пароль.", "danger")

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    log_activity(current_user.id, "logout", "Вихід із системи")
    logout_user()
    flash("Ви вийшли з облікового запису.", "success")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    status_filter = request.args.get("status", "all")
    query = Task.query.filter_by(user_id=current_user.id)

    if status_filter in ("new", "in_progress", "done"):
        query = query.filter_by(status=status_filter)

    tasks = query.order_by(Task.due_date.is_(None), Task.due_date.asc(), Task.created_at.desc()).all()
    stats = get_dashboard_stats(current_user.id)
    return render_template("dashboard.html", tasks=tasks, stats=stats, status_filter=status_filter)


@app.route("/tasks/new", methods=["GET", "POST"])
@login_required
def new_task():
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()
        due_date_text = request.form.get("due_date", "")
        status = request.form.get("status", "new")

        if not title:
            flash("Введіть назву завдання.", "danger")
            return render_template("task_form.html", task=None)

        due_date = None
        if due_date_text:
            try:
                due_date = datetime.strptime(due_date_text, "%Y-%m-%d").date()
            except ValueError:
                flash("Некоректна дата дедлайну.", "danger")
                return render_template("task_form.html", task=None)

        if status not in ("new", "in_progress", "done"):
            status = "new"

        task = Task(
            title=title,
            description=description,
            due_date=due_date,
            status=status,
            user_id=current_user.id
        )
        db.session.add(task)
        db.session.commit()
        invalidate_dashboard_cache(current_user.id)
        log_activity(current_user.id, "task_created", title)
        flash("Завдання створено.", "success")
        return redirect(url_for("dashboard"))

    return render_template("task_form.html", task=None)


@app.route("/tasks/<int:task_id>/edit", methods=["GET", "POST"])
@login_required
def edit_task(task_id):
    task = Task.query.filter_by(id=task_id, user_id=current_user.id).first_or_404()

    if request.method == "POST":
        title = request.form.get("title", "").strip()
        if not title:
            flash("Назва завдання не може бути порожньою.", "danger")
            return render_template("task_form.html", task=task)

        task.title = title
        task.description = request.form.get("description", "").strip()
        task.status = request.form.get("status", "new")
        if task.status not in ("new", "in_progress", "done"):
            task.status = "new"

        due_date_text = request.form.get("due_date", "")
        try:
            task.due_date = datetime.strptime(due_date_text, "%Y-%m-%d").date() if due_date_text else None
        except ValueError:
            flash("Некоректна дата дедлайну.", "danger")
            return render_template("task_form.html", task=task)

        db.session.commit()
        invalidate_dashboard_cache(current_user.id)
        log_activity(current_user.id, "task_updated", task.title)
        flash("Зміни збережено.", "success")
        return redirect(url_for("dashboard"))

    return render_template("task_form.html", task=task)


@app.route("/tasks/<int:task_id>/delete", methods=["POST"])
@login_required
def delete_task(task_id):
    task = Task.query.filter_by(id=task_id, user_id=current_user.id).first_or_404()
    title = task.title
    db.session.delete(task)
    db.session.commit()
    invalidate_dashboard_cache(current_user.id)
    log_activity(current_user.id, "task_deleted", title)
    flash("Завдання видалено.", "success")
    return redirect(url_for("dashboard"))


@app.route("/notes", methods=["GET", "POST"])
@login_required
def notes():
    if not mongo_is_available():
        flash("MongoDB недоступна. Перевірте, чи запущений сервер MongoDB.", "warning")
        return render_template("notes.html", notes_list=[])

    if request.method == "POST":
        content = request.form.get("content", "").strip()
        if content:
            mongo_db.notes.insert_one({
                "user_id": current_user.id,
                "content": content,
                "created_at": datetime.utcnow()
            })
            log_activity(current_user.id, "note_created", content[:80])
            flash("Нотатку збережено в MongoDB.", "success")
        else:
            flash("Текст нотатки не може бути порожнім.", "danger")
        return redirect(url_for("notes"))

    notes_list = list(
        mongo_db.notes.find({"user_id": current_user.id}).sort("created_at", -1)
    )
    return render_template("notes.html", notes_list=notes_list)


@app.route("/notes/<note_id>/delete", methods=["POST"])
@login_required
def delete_note(note_id):
    if not mongo_is_available():
        flash("MongoDB недоступна.", "danger")
        return redirect(url_for("notes"))

    try:
        result = mongo_db.notes.delete_one({
            "_id": ObjectId(note_id),
            "user_id": current_user.id
        })
        if result.deleted_count:
            log_activity(current_user.id, "note_deleted", note_id)
            flash("Нотатку видалено.", "success")
        else:
            flash("Нотатку не знайдено.", "warning")
    except Exception:
        flash("Некоректний ідентифікатор нотатки.", "danger")

    return redirect(url_for("notes"))


@app.route("/health")
def health():
    return {
        "app": "StudyPlanner",
        "sql": "connected",
        "mongodb": "connected" if mongo_is_available() else "unavailable",
        "redis": "connected" if REDIS_AVAILABLE else "unavailable"
    }


if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    print("StudyPlanner запускається: http://127.0.0.1:5000")
    app.run(debug=True)
