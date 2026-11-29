import os
from datetime import timedelta
import sqlite3
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, session, jsonify
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-secret-change-later")
app.permanent_session_lifetime = timedelta(days=30)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "pulse.db")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    with conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS posts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                content TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
    conn.close()


@app.route("/")
def feed():
    conn = get_db()
    posts = conn.execute("SELECT * FROM posts ORDER BY id DESC").fetchall()
    conn.close()
    return render_template("feed.html", user=session.get("user"), posts=posts)


@app.route("/signup", methods=["GET", "POST"])
@app.route("/register", methods=["GET", "POST"])
def register():
    error = None
    if request.method == "POST":
        username = request.form["username"].strip().lower()
        password = request.form["password"]

        if len(username) < 3:
            error = "Username kam se kam 3 letters ka hona chahiye."
        elif len(password) < 4:
            error = "Password kam se kam 4 characters ka hona chahiye."
        else:
            pw_hash = generate_password_hash(password)
            conn = get_db()
            try:
                with conn:
                    conn.execute(
                        "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                        (username, pw_hash),
                    )
                session["user"] = username
                conn.close()
                return redirect(url_for("feed"))
            except sqlite3.IntegrityError:
                error = "Ye username pehle se exist karta hai."
                conn.close()

    return render_template("auth.html", mode="Sign up", error=error, user=session.get("user"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form["username"].strip().lower()
        password = request.form["password"]

        conn = get_db()
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,),
        ).fetchone()
        conn.close()

        if user and check_password_hash(user["password_hash"], password):
            session.permanent = True
            session["user"] = user["username"]
            return redirect(url_for("feed"))
        error = "Username ya password galat hai."

    return render_template("auth.html", mode="Login", error=error, user=session.get("user"))


@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect(url_for("feed"))


@app.route("/post", methods=["POST"])
def create_post():
    if "user" not in session:
        return redirect(url_for("login"))

    content = request.form["content"].strip()
    if content:
        now = datetime.now().strftime("%d %b, %I:%M %p")
        conn = get_db()
        with conn:
            conn.execute(
                "INSERT INTO posts (username, content, created_at) VALUES (?, ?, ?)",
                (session["user"], content, now),
            )
        conn.close()

    return redirect(url_for("feed"))

@app.route("/api/posts")
def api_posts():
    conn = get_db()
    rows = conn.execute(
        "SELECT id, username, content, created_at FROM posts ORDER BY id DESC"
    ).fetchall()
    conn.close()

    formatted = [
        {
            "id": r["id"],
            "username": r["username"],
            "content": r["content"],
            "created_at": r["created_at"],
        }
        for r in rows
    ]
    return jsonify({"posts": formatted})
@app.route("/api/posts/<int:post_id>/delete", methods=["POST"])
def delete_post(post_id):
    if "user" not in session:
        return jsonify({"ok": False, "error": "Login required"}), 401
    conn = get_db()
    row = conn.execute(
        "SELECT id, username FROM posts WHERE id = ?",
        (post_id,),
    ).fetchone()

    if not row:
        conn.close()
        return jsonify({"ok": False, "error": "Post not found"}), 404

    if row["username"] != session["user"]:
        conn.close()
        return jsonify({"ok": False, "error": "Not allowed"}), 403

    with conn:
        conn.execute("DELETE FROM posts WHERE id = ?", (post_id,))
    conn.close()
    return jsonify({"ok": True, "id": post_id})

if __name__ == "__main__":
    init_db()
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)




@app.route("/manifest.json")
def manifest_file():
    return app.send_static_file("manifest.json")
