from datetime import datetime, timezone
from functools import wraps
import json
import os
import secrets
import sqlite3
import uuid

from flask import Flask, flash, redirect, render_template, request, session, url_for
from PIL import Image
import imagehash
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

UPLOAD_FOLDER = "uploads"
DATABASE_PATH = os.getenv("DATABASE_PATH", "data/sportshield.db")
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}
HASH_THRESHOLD = 5
DEFAULT_ADMIN_PASSWORD = "admin123"
GEMINI_MODEL_NAME = os.getenv("GEMINI_MODEL_NAME", "gemini-2.0-flash")

# Try importing Gemini safely. Set GEMINI_API_KEY in your shell to enable it.
try:
    from google import genai
    from google.genai import types

    GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
    if GEMINI_API_KEY:
        GEMINI_CLIENT = genai.Client(api_key=GEMINI_API_KEY)
        GEMINI_AVAILABLE = True
    else:
        GEMINI_CLIENT = None
        GEMINI_AVAILABLE = False
except ImportError:
    GEMINI_CLIENT = None
    GEMINI_AVAILABLE = False

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", secrets.token_hex(32))
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true"

ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD_HASH = os.getenv("ADMIN_PASSWORD_HASH")
if not ADMIN_PASSWORD_HASH:
    ADMIN_PASSWORD_HASH = generate_password_hash(os.getenv("ADMIN_PASSWORD", DEFAULT_ADMIN_PASSWORD))
USING_DEFAULT_PASSWORD = (
    not os.getenv("ADMIN_PASSWORD")
    and not os.getenv("ADMIN_PASSWORD_HASH")
)

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
database_dir = os.path.dirname(DATABASE_PATH)
if database_dir:
    os.makedirs(database_dir, exist_ok=True)

DEFAULT_AI_REVIEW = {
    "enabled": False,
    "model": GEMINI_MODEL_NAME,
    "verdict": "Not configured",
    "media_category": "Unknown",
    "risk_level": "Unavailable",
    "summary": "Add GEMINI_API_KEY to enable Google Gemini image analysis.",
    "signals": [],
}


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def get_db():
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    with get_db() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS fingerprints (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                hash TEXT NOT NULL UNIQUE,
                first_filename TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT NOT NULL,
                hash TEXT,
                result TEXT NOT NULL,
                status TEXT NOT NULL,
                match_distance INTEGER,
                ai_enabled INTEGER NOT NULL,
                ai_model TEXT NOT NULL,
                ai_verdict TEXT,
                ai_media_category TEXT,
                ai_risk_level TEXT,
                ai_summary TEXT,
                ai_signals TEXT,
                reviewer TEXT,
                created_at TEXT NOT NULL
            )
        """)


def load_fingerprints():
    with get_db() as db:
        rows = db.execute("SELECT hash FROM fingerprints").fetchall()
    return [imagehash.hex_to_hash(row["hash"]) for row in rows]


def save_fingerprint(hash_value, filename):
    with get_db() as db:
        db.execute(
            "INSERT OR IGNORE INTO fingerprints (hash, first_filename, created_at) VALUES (?, ?, ?)",
            (str(hash_value), filename, utc_now()),
        )


def save_scan(filename, hash_value, result, status, match_distance, ai_review, reviewer):
    with get_db() as db:
        db.execute(
            """
            INSERT INTO scans (
                filename, hash, result, status, match_distance, ai_enabled, ai_model,
                ai_verdict, ai_media_category, ai_risk_level, ai_summary, ai_signals,
                reviewer, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                filename,
                str(hash_value) if hash_value else None,
                result,
                status,
                match_distance,
                1 if ai_review.get("enabled") else 0,
                ai_review.get("model", GEMINI_MODEL_NAME),
                ai_review.get("verdict"),
                ai_review.get("media_category"),
                ai_review.get("risk_level"),
                ai_review.get("summary"),
                json.dumps(ai_review.get("signals", [])),
                reviewer,
                utc_now(),
            ),
        )


def scan_metrics():
    with get_db() as db:
        row = db.execute("""
            SELECT
                COUNT(*) AS total_scans,
                SUM(CASE WHEN status = 'danger' THEN 1 ELSE 0 END) AS flagged_scans,
                SUM(CASE WHEN ai_enabled = 1 THEN 1 ELSE 0 END) AS ai_scans
            FROM scans
        """).fetchone()
        fingerprint_count = db.execute("SELECT COUNT(*) AS count FROM fingerprints").fetchone()["count"]

    return {
        "fingerprint_count": fingerprint_count,
        "total_scans": row["total_scans"] or 0,
        "flagged_scans": row["flagged_scans"] or 0,
        "ai_scans": row["ai_scans"] or 0,
    }


def recent_scans(limit=6):
    with get_db() as db:
        rows = db.execute(
            """
            SELECT filename, result, status, match_distance, ai_risk_level, ai_media_category, reviewer, created_at
            FROM scans
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def build_ai_review(img):
    if not GEMINI_AVAILABLE:
        return DEFAULT_AI_REVIEW.copy()

    try:
        response = GEMINI_CLIENT.models.generate_content(
            model=GEMINI_MODEL_NAME,
            contents=[
                """
                You are a sports media rights analyst. Review this image for likely sports-media reuse.
                Return only compact JSON with these keys:
                verdict: one sentence,
                media_category: one of broadcast_frame, social_graphic, fan_content, team_media, other,
                risk_level: one of low, medium, high,
                summary: a short reviewer-facing explanation,
                signals: an array of up to four visible risk signals.
                """,
                img,
            ],
            config=types.GenerateContentConfig(
                response_mime_type="application/json",
                temperature=0.2,
            ),
        )
        text = response.text.strip()
        if text.startswith("```"):
            text = text.strip("`")
            text = text.removeprefix("json").strip()
        review = json.loads(text)
        return {
            "enabled": True,
            "model": GEMINI_MODEL_NAME,
            "verdict": review.get("verdict", "Gemini review completed."),
            "media_category": review.get("media_category", "other"),
            "risk_level": review.get("risk_level", "medium"),
            "summary": review.get("summary", ""),
            "signals": review.get("signals", []),
        }
    except Exception:
        return {
            "enabled": True,
            "model": GEMINI_MODEL_NAME,
            "verdict": "Gemini review unavailable",
            "media_category": "Unknown",
            "risk_level": "Unavailable",
            "summary": "The perceptual hash scan completed, but Gemini could not return a structured review.",
            "signals": [],
        }


def csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def validate_csrf():
    return request.form.get("csrf_token") == session.get("csrf_token")


def safe_next_url():
    next_url = request.args.get("next")
    if next_url and next_url.startswith("/") and not next_url.startswith("//"):
        return next_url
    return url_for("index")


def login_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if not session.get("authenticated"):
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped_view


@app.context_processor
def inject_security_context():
    return {
        "csrf_token": csrf_token,
        "current_user": session.get("username"),
    }


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("authenticated"):
        return redirect(url_for("index"))

    if request.method == "POST":
        if not validate_csrf():
            flash("Your session expired. Please try again.", "warning")
            return redirect(url_for("login"))

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if username == ADMIN_USERNAME and check_password_hash(ADMIN_PASSWORD_HASH, password):
            session.clear()
            session["authenticated"] = True
            session["username"] = username
            csrf_token()
            flash("Signed in successfully.", "success")
            return redirect(safe_next_url())

        flash("Invalid username or password.", "danger")

    return render_template(
        "login.html",
        using_default_password=USING_DEFAULT_PASSWORD,
        default_username=ADMIN_USERNAME,
        default_password=DEFAULT_ADMIN_PASSWORD,
    )


@app.route("/logout", methods=["POST"])
def logout():
    if not validate_csrf():
        flash("Your session expired. Please try again.", "warning")
        return redirect(url_for("index"))

    session.clear()
    flash("Signed out securely.", "success")
    return redirect(url_for("login"))


@app.route("/", methods=["GET", "POST"])
@login_required
def index():
    result = None
    ai_review = DEFAULT_AI_REVIEW.copy()
    status = ""
    hash_value = ""
    match_distance = None
    metrics = scan_metrics()

    if request.method == "POST":
        if not validate_csrf():
            result = "Session Expired"
            ai_review["summary"] = "Refresh the page and try your upload again."
            status = "warning"
            save_scan("csrf_failure", None, result, status, None, ai_review, session.get("username"))
        else:
            file = request.files.get("file")
            if not file or not file.filename:
                result = "Upload an image to scan"
                status = "warning"
                save_scan("missing_file", None, result, status, None, ai_review, session.get("username"))
            elif not allowed_file(file.filename):
                result = "Unsupported file type"
                ai_review["summary"] = "Use PNG, JPG, JPEG, or WEBP images."
                status = "warning"
                save_scan(file.filename, None, result, status, None, ai_review, session.get("username"))
            else:
                filename = secure_filename(file.filename)
                stored_filename = f"{uuid.uuid4().hex}_{filename}"
                path = os.path.join(app.config["UPLOAD_FOLDER"], stored_filename)
                file.save(path)

                try:
                    with Image.open(path) as img:
                        img.verify()

                    with Image.open(path) as img:
                        img = img.convert("RGB")
                        hash_value = imagehash.phash(img)
                        stored_hashes = load_fingerprints()
                        distances = [abs(stored_hash - hash_value) for stored_hash in stored_hashes]
                        match_distance = min(distances) if distances else None

                        duplicate = match_distance is not None and match_distance < HASH_THRESHOLD

                        if duplicate:
                            result = "Possible Reused Content"
                            status = "danger"
                        else:
                            result = "Looks Original"
                            status = "success"
                            save_fingerprint(hash_value, filename)

                        ai_review = build_ai_review(img)
                        save_scan(
                            filename,
                            hash_value,
                            result,
                            status,
                            match_distance,
                            ai_review,
                            session.get("username"),
                        )
                except Exception:
                    result = "Could Not Read Image"
                    ai_review["summary"] = "The upload did not look like a valid image file."
                    status = "warning"
                    save_scan(filename, None, result, status, None, ai_review, session.get("username"))

        metrics = scan_metrics()

    return render_template(
        "index.html",
        result=result,
        ai_review=ai_review,
        status=status,
        hash_value=hash_value,
        match_distance=match_distance,
        metrics=metrics,
        recent_scans=recent_scans(),
        stored_count=metrics["fingerprint_count"],
        ai_enabled=GEMINI_AVAILABLE,
        ai_model=GEMINI_MODEL_NAME,
        threshold=HASH_THRESHOLD,
        using_default_password=USING_DEFAULT_PASSWORD,
    )


@app.errorhandler(RequestEntityTooLarge)
def handle_large_file(_error):
    if not session.get("authenticated"):
        return redirect(url_for("login"))

    metrics = scan_metrics()
    return render_template(
        "index.html",
        result="File Too Large",
        ai_review={
            **DEFAULT_AI_REVIEW,
            "summary": "Upload an image smaller than 8 MB.",
        },
        status="warning",
        hash_value="",
        match_distance=None,
        metrics=metrics,
        recent_scans=recent_scans(),
        stored_count=metrics["fingerprint_count"],
        ai_enabled=GEMINI_AVAILABLE,
        ai_model=GEMINI_MODEL_NAME,
        threshold=HASH_THRESHOLD,
        using_default_password=USING_DEFAULT_PASSWORD,
    ), 413


@app.route("/healthz")
def healthz():
    return {
        "status": "ok",
        "google_ai": "gemini_configured" if GEMINI_AVAILABLE else "gemini_not_configured",
        "model": GEMINI_MODEL_NAME,
        "database": "connected",
    }

init_db()

if __name__ == "__main__":
    app.run(debug=True, port=int(os.getenv("PORT", "5000")))
