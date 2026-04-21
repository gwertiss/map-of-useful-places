from flask import Flask, jsonify, request, send_from_directory, session
from flask_cors import CORS
from werkzeug.security import check_password_hash, generate_password_hash
import json
import os
import sqlite3
from datetime import datetime


app = Flask(__name__)
app.secret_key = os.environ.get("MAP_APP_SECRET", "change-this-secret-key")
CORS(app, supports_credentials=True)

DB_PATH = "places.db"
USERS_FILE = "users.txt"
DEFAULT_ADMIN_USERNAME = os.environ.get("MAP_ADMIN_USERNAME", "admin")
DEFAULT_ADMIN_PASSWORD = os.environ.get("MAP_ADMIN_PASSWORD", "adminnixpri123")


def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def ensure_column(conn, table_name, column_name, column_definition):
    cursor = conn.cursor()
    columns = [row["name"] for row in cursor.execute(f"PRAGMA table_info({table_name})").fetchall()]
    if column_name not in columns:
        cursor.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_definition}")
        conn.commit()


def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS places (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT,
            description TEXT,
            category TEXT,
            address TEXT,
            lat REAL,
            lng REAL,
            created_by TEXT,
            created_at TEXT
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS pending_places (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT,
            description TEXT,
            category TEXT,
            address TEXT,
            lat REAL,
            lng REAL,
            submitted_by TEXT,
            submitted_at TEXT
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS place_votes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            place_id INTEGER NOT NULL,
            username TEXT NOT NULL,
            vote INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(place_id, username)
        )
        """
    )

    ensure_column(conn, "places", "created_by", "created_by TEXT")
    ensure_column(conn, "places", "created_at", "created_at TEXT")

    conn.commit()
    conn.close()


def load_users():
    if not os.path.exists(USERS_FILE):
        return []

    users = []
    with open(USERS_FILE, "r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()
            if not line:
                continue
            users.append(json.loads(line))
    return users


def save_users(users):
    with open(USERS_FILE, "w", encoding="utf-8") as file:
        for user in users:
            file.write(json.dumps(user, ensure_ascii=False) + "\n")


def ensure_admin_user():
    users = load_users()
    for user in users:
        if user["username"] == DEFAULT_ADMIN_USERNAME:
            if not check_password_hash(user["password_hash"], DEFAULT_ADMIN_PASSWORD):
                user["password_hash"] = generate_password_hash(DEFAULT_ADMIN_PASSWORD)
                save_users(users)
            return

    users.append(
        {
            "username": DEFAULT_ADMIN_USERNAME,
            "password_hash": generate_password_hash(DEFAULT_ADMIN_PASSWORD),
            "role": "admin",
            "created_at": datetime.utcnow().isoformat()
        }
    )
    save_users(users)


def sanitize_user(user):
    return {
        "username": user["username"],
        "role": user["role"],
        "created_at": user["created_at"]
    }


def find_user(username):
    normalized_username = str(username or "").strip().lower()
    for user in load_users():
        if user["username"].lower() == normalized_username:
            return user
    return None


def require_login():
    if not session.get("username"):
        return jsonify({"error": "auth_required"}), 401
    return None


def require_admin():
    if session.get("role") != "admin":
        return jsonify({"error": "admin_required"}), 403
    return None


def current_username():
    return session.get("username")


def row_to_place(row, username=None):
    place_id = row["id"]
    conn = get_db_connection()
    cursor = conn.cursor()

    likes = cursor.execute(
        "SELECT COUNT(*) FROM place_votes WHERE place_id=? AND vote=1",
        (place_id,)
    ).fetchone()[0]
    dislikes = cursor.execute(
        "SELECT COUNT(*) FROM place_votes WHERE place_id=? AND vote=-1",
        (place_id,)
    ).fetchone()[0]

    current_vote = 0
    if username:
        vote_row = cursor.execute(
            "SELECT vote FROM place_votes WHERE place_id=? AND username=?",
            (place_id, username)
        ).fetchone()
        if vote_row:
            current_vote = vote_row["vote"]

    conn.close()

    return {
        "id": row["id"],
        "name": row["name"],
        "description": row["description"],
        "category": row["category"],
        "address": row["address"],
        "lat": row["lat"],
        "lng": row["lng"],
        "created_by": row["created_by"],
        "created_at": row["created_at"],
        "likes": likes,
        "dislikes": dislikes,
        "current_vote": current_vote
    }


def normalize_place_payload(data):
    return {
        "name": str(data.get("name", "")).strip(),
        "description": str(data.get("description", "")).strip(),
        "category": str(data.get("category", "")).strip(),
        "address": str(data.get("address", "")).strip(),
        "lat": float(data.get("lat")),
        "lng": float(data.get("lng"))
    }


init_db()
ensure_admin_user()


@app.route("/")
def home():
    return send_from_directory(".", "index.html")


@app.route("/register", methods=["POST"])
def register():
    data = request.get_json(force=True)
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", "")).strip()

    if len(username) < 3 or len(password) < 5:
        return jsonify({"error": "invalid_credentials"}), 400

    users = load_users()
    if any(user["username"].lower() == username.lower() for user in users):
        return jsonify({"error": "user_exists"}), 409

    new_user = {
        "username": username,
        "password_hash": generate_password_hash(password),
        "role": "user",
        "created_at": datetime.utcnow().isoformat()
    }
    users.append(new_user)
    save_users(users)

    session["username"] = new_user["username"]
    session["role"] = new_user["role"]

    return jsonify({"status": "ok", "user": sanitize_user(new_user)})


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(force=True)
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", "")).strip()

    user = find_user(username)
    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify({"error": "invalid_login"}), 401

    session["username"] = user["username"]
    session["role"] = user["role"]
    return jsonify({"status": "ok", "user": sanitize_user(user)})


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify({"status": "ok"})


@app.route("/me")
def me():
    username = session.get("username")
    if not username:
        return jsonify({"user": None})

    user = find_user(username)
    if not user:
        session.clear()
        return jsonify({"user": None})

    session["username"] = user["username"]
    session["role"] = user["role"]
    return jsonify({"user": sanitize_user(user)})


@app.route("/admin/users")
def admin_users():
    admin_error = require_admin()
    if admin_error:
        return admin_error

    users = [sanitize_user(user) for user in load_users()]
    users.sort(key=lambda item: item["created_at"], reverse=True)
    return jsonify(users)


@app.route("/admin/delete_user", methods=["POST"])
def admin_delete_user():
    admin_error = require_admin()
    if admin_error:
        return admin_error

    data = request.get_json(force=True)
    username = str(data.get("username", "")).strip()

    if username.lower() == DEFAULT_ADMIN_USERNAME.lower():
        return jsonify({"error": "cannot_delete_default_admin"}), 400

    users = [user for user in load_users() if user["username"].lower() != username.lower()]
    save_users(users)
    return jsonify({"status": "deleted"})


@app.route("/add_place", methods=["POST"])
def add_place():
    login_error = require_login()
    if login_error:
        return login_error

    data = normalize_place_payload(request.get_json(force=True))
    now = datetime.utcnow().isoformat()
    username = current_username()
    conn = get_db_connection()
    cursor = conn.cursor()

    if session.get("role") == "admin":
        cursor.execute(
            """
            INSERT INTO places
            (name, description, category, address, lat, lng, created_by, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                data["name"],
                data["description"],
                data["category"],
                data["address"],
                data["lat"],
                data["lng"],
                username,
                now
            )
        )
        place_id = cursor.lastrowid
        conn.commit()
        row = cursor.execute("SELECT * FROM places WHERE id=?", (place_id,)).fetchone()
        conn.close()
        return jsonify({"status": "approved", "place": row_to_place(row, username)})

    cursor.execute(
        """
        INSERT INTO pending_places
        (name, description, category, address, lat, lng, submitted_by, submitted_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            data["name"],
            data["description"],
            data["category"],
            data["address"],
            data["lat"],
            data["lng"],
            username,
            now
        )
    )
    conn.commit()
    conn.close()
    return jsonify({"status": "pending"})


@app.route("/get_places")
def get_places():
    conn = get_db_connection()
    cursor = conn.cursor()
    rows = cursor.execute("SELECT * FROM places ORDER BY id DESC").fetchall()
    conn.close()

    username = current_username()
    places = [row_to_place(row, username) for row in rows]
    return jsonify(places)


@app.route("/moderation/pending")
def moderation_pending():
    admin_error = require_admin()
    if admin_error:
        return admin_error

    conn = get_db_connection()
    cursor = conn.cursor()
    rows = cursor.execute("SELECT * FROM pending_places ORDER BY id DESC").fetchall()
    conn.close()

    pending = []
    for row in rows:
        pending.append(
            {
                "id": row["id"],
                "name": row["name"],
                "description": row["description"],
                "category": row["category"],
                "address": row["address"],
                "lat": row["lat"],
                "lng": row["lng"],
                "submitted_by": row["submitted_by"],
                "submitted_at": row["submitted_at"]
            }
        )

    return jsonify(pending)


@app.route("/moderation/approve/<int:pending_id>", methods=["POST"])
def moderation_approve(pending_id):
    admin_error = require_admin()
    if admin_error:
        return admin_error

    conn = get_db_connection()
    cursor = conn.cursor()
    row = cursor.execute("SELECT * FROM pending_places WHERE id=?", (pending_id,)).fetchone()

    if not row:
        conn.close()
        return jsonify({"error": "pending_not_found"}), 404

    cursor.execute(
        """
        INSERT INTO places
        (name, description, category, address, lat, lng, created_by, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            row["name"],
            row["description"],
            row["category"],
            row["address"],
            row["lat"],
            row["lng"],
            row["submitted_by"],
            datetime.utcnow().isoformat()
        )
    )
    cursor.execute("DELETE FROM pending_places WHERE id=?", (pending_id,))
    conn.commit()
    conn.close()
    return jsonify({"status": "approved"})


@app.route("/moderation/reject/<int:pending_id>", methods=["POST"])
def moderation_reject(pending_id):
    admin_error = require_admin()
    if admin_error:
        return admin_error

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM pending_places WHERE id=?", (pending_id,))
    conn.commit()
    conn.close()
    return jsonify({"status": "rejected"})


@app.route("/vote/<int:place_id>", methods=["POST"])
def vote(place_id):
    login_error = require_login()
    if login_error:
        return login_error

    data = request.get_json(force=True)
    vote_value = int(data.get("value", 0))
    if vote_value not in (-1, 1):
        return jsonify({"error": "invalid_vote"}), 400

    username = current_username()
    conn = get_db_connection()
    cursor = conn.cursor()
    existing = cursor.execute(
        "SELECT id, vote FROM place_votes WHERE place_id=? AND username=?",
        (place_id, username)
    ).fetchone()

    if existing and existing["vote"] == vote_value:
        cursor.execute("DELETE FROM place_votes WHERE id=?", (existing["id"],))
        current_vote = 0
    elif existing:
        cursor.execute(
            "UPDATE place_votes SET vote=?, created_at=? WHERE id=?",
            (vote_value, datetime.utcnow().isoformat(), existing["id"])
        )
        current_vote = vote_value
    else:
        cursor.execute(
            """
            INSERT INTO place_votes (place_id, username, vote, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (place_id, username, vote_value, datetime.utcnow().isoformat())
        )
        current_vote = vote_value

    conn.commit()

    likes = cursor.execute(
        "SELECT COUNT(*) FROM place_votes WHERE place_id=? AND vote=1",
        (place_id,)
    ).fetchone()[0]
    dislikes = cursor.execute(
        "SELECT COUNT(*) FROM place_votes WHERE place_id=? AND vote=-1",
        (place_id,)
    ).fetchone()[0]
    conn.close()

    return jsonify(
        {
            "status": "ok",
            "likes": likes,
            "dislikes": dislikes,
            "current_vote": current_vote
        }
    )


@app.route("/delete_last", methods=["POST"])
def delete_last():
    admin_error = require_admin()
    if admin_error:
        return admin_error

    conn = get_db_connection()
    cursor = conn.cursor()
    row = cursor.execute("SELECT id FROM places ORDER BY id DESC LIMIT 1").fetchone()
    if row:
        cursor.execute("DELETE FROM place_votes WHERE place_id=?", (row["id"],))
        cursor.execute("DELETE FROM places WHERE id=?", (row["id"],))
    conn.commit()
    conn.close()
    return jsonify({"status": "deleted"})


@app.route("/delete_place/<int:place_id>", methods=["POST"])
def delete_place(place_id):
    admin_error = require_admin()
    if admin_error:
        return admin_error

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM place_votes WHERE place_id=?", (place_id,))
    cursor.execute("DELETE FROM places WHERE id=?", (place_id,))
    conn.commit()
    conn.close()
    return jsonify({"status": "deleted"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
