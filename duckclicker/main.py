import hashlib, json, os, re, secrets, sqlite3, time
from pathlib import Path
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
DATA_DIR = Path(os.getenv("DATA_DIR", "/tmp/duckclicker"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB = DATA_DIR / "duckclicker.sqlite3"
COOKIE = "duck_session"
SESSION_DAYS = 365
app = FastAPI(title="Duck Clicker API")

class DBConnection:
    """Small adapter so the same SQL works with SQLite and PostgreSQL."""
    def __init__(self, raw, postgres=False):
        self.raw = raw
        self.postgres = postgres
    def execute(self, query, params=()):
        if self.postgres:
            query = query.replace("?", "%s")
        return self.raw.execute(query, params)
    def __enter__(self):
        self.raw.__enter__()
        return self
    def __exit__(self, exc_type, exc, tb):
        return self.raw.__exit__(exc_type, exc, tb)
    def close(self):
        return self.raw.close()

def connect():
    if DATABASE_URL:
        import psycopg
        from psycopg.rows import dict_row
        raw = psycopg.connect(DATABASE_URL, row_factory=dict_row, connect_timeout=10)
        return DBConnection(raw, postgres=True)
    raw = sqlite3.connect(DB, timeout=20)
    raw.row_factory = sqlite3.Row
    raw.execute("PRAGMA foreign_keys=ON")
    return DBConnection(raw)

with connect() as db:
    if not DATABASE_URL:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("""CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL COLLATE NOCASE, password_hash TEXT NOT NULL, created_at BIGINT NOT NULL)""")
        db.execute("""CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at BIGINT NOT NULL)""")
        db.execute("""CREATE TABLE IF NOT EXISTS saves (user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, payload TEXT NOT NULL, updated_at BIGINT NOT NULL)""")
    else:
        db.execute("""CREATE TABLE IF NOT EXISTS users (id BIGSERIAL PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, created_at BIGINT NOT NULL)""")
        db.execute("""CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at BIGINT NOT NULL)""")
        db.execute("""CREATE TABLE IF NOT EXISTS saves (user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, payload TEXT NOT NULL, updated_at BIGINT NOT NULL)""")
        db.execute("CREATE UNIQUE INDEX IF NOT EXISTS users_username_lower_idx ON users (lower(username))")

# One-time best-effort migration from the old ephemeral SQLite file to PostgreSQL.
def migrate_legacy_sqlite():
    if not DATABASE_URL or not DB.exists():
        return
    try:
        legacy = sqlite3.connect(DB)
        legacy.row_factory = sqlite3.Row
        users = legacy.execute("SELECT id, username, password_hash, created_at FROM users").fetchall()
        sessions = legacy.execute("SELECT token_hash, user_id, expires_at FROM sessions").fetchall()
        saves = legacy.execute("SELECT user_id, payload, updated_at FROM saves").fetchall()
        legacy.close()
        if not (users or sessions or saves):
            return
        with connect() as db:
            for row in users:
                db.execute("INSERT INTO users(id,username,password_hash,created_at) VALUES(?,?,?,?) ON CONFLICT(id) DO NOTHING",
                           (row["id"], row["username"], row["password_hash"], row["created_at"]))
            for row in sessions:
                db.execute("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?) ON CONFLICT(token_hash) DO NOTHING",
                           (row["token_hash"], row["user_id"], row["expires_at"]))
            for row in saves:
                db.execute("INSERT INTO saves(user_id,payload,updated_at) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET payload=EXCLUDED.payload,updated_at=EXCLUDED.updated_at WHERE saves.updated_at < EXCLUDED.updated_at",
                           (row["user_id"], row["payload"], row["updated_at"]))
            db.execute("SELECT setval(pg_get_serial_sequence('users','id'), COALESCE((SELECT MAX(id) FROM users), 1), true)")
    except Exception as exc:
        print("Legacy SQLite migration skipped:", str(exc))


migrate_legacy_sqlite()

def password_hash(password: str, salt: bytes | None = None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310_000)
    return salt.hex() + ":" + digest.hex()

def verify_password(password, encoded):
    try:
        salt_hex, digest_hex = encoded.split(":", 1)
        actual = password_hash(password, bytes.fromhex(salt_hex)).split(":", 1)[1]
        return secrets.compare_digest(actual, digest_hex)
    except Exception:
        return False

def token_digest(token):
    return hashlib.sha256(token.encode()).hexdigest()

def set_session(response: Response, user_id: int):
    token = secrets.token_urlsafe(48)
    expires = int(time.time()) + SESSION_DAYS * 86400
    with connect() as db:
        db.execute("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)", (token_digest(token), user_id, expires))
    response.set_cookie(COOKIE, token, max_age=SESSION_DAYS*86400, httponly=True, secure=os.getenv("COOKIE_SECURE", "1") == "1", samesite="lax", path="/")

def current_user(request: Request):
    token = request.cookies.get(COOKIE)
    if not token:
        return None
    with connect() as db:
        return db.execute("SELECT users.id, users.username FROM sessions JOIN users ON users.id=sessions.user_id WHERE sessions.token_hash=? AND sessions.expires_at>?", (token_digest(token), int(time.time()))).fetchone()

class Credentials(BaseModel):
    username: str = Field(min_length=3, max_length=24)
    password: str = Field(min_length=8, max_length=128)

class SavePayload(BaseModel):
    save: str = Field(max_length=1_000_000)

@app.get("/api/health")
def health():
    return {"ok": True}

@app.post("/api/register")
def register(data: Credentials, response: Response):
    if not re.fullmatch(r"[A-Za-zА-Яа-яЁё0-9_-]{3,24}", data.username):
        raise HTTPException(400, "Логин: 3–24 символа, буквы, цифры, _ или -")
    try:
        with connect() as db:
            cur = db.execute("INSERT INTO users(username,password_hash,created_at) VALUES(?,?,?) RETURNING id", (data.username, password_hash(data.password), int(time.time())))
            user_id = cur.fetchone()["id"]
    except Exception as exc:
        if isinstance(exc, sqlite3.IntegrityError) or exc.__class__.__name__ == "UniqueViolation":
            raise HTTPException(409, "Такой логин уже занят")
        raise
    set_session(response, user_id)
    return {"ok": True, "username": data.username}

@app.post("/api/login")
def login(data: Credentials, response: Response):
    with connect() as db:
        user = db.execute("SELECT id,username,password_hash FROM users WHERE lower(username)=lower(?)", (data.username,)).fetchone()
    if not user or not verify_password(data.password, user["password_hash"]):
        raise HTTPException(401, "Неверный логин или пароль")
    set_session(response, user["id"])
    return {"ok": True, "username": user["username"]}

@app.get("/api/me")
def me(request: Request):
    user = current_user(request)
    if not user:
        raise HTTPException(401, "Нет активной сессии")
    return {"ok": True, "username": user["username"]}

@app.get("/api/save")
def get_save(request: Request):
    user = current_user(request)
    if not user:
        raise HTTPException(401, "Нужно войти в аккаунт")
    with connect() as db:
        row = db.execute("SELECT payload FROM saves WHERE user_id=?", (user["id"],)).fetchone()
    return {"save": row["payload"] if row else None}

@app.post("/api/save")
def put_save(data: SavePayload, request: Request):
    user = current_user(request)
    if not user:
        raise HTTPException(401, "Нужно войти в аккаунт")
    try:
        parsed = json.loads(data.save)
        if not isinstance(parsed, dict):
            raise ValueError()
    except Exception:
        raise HTTPException(400, "Некорректное сохранение")
    with connect() as db:
        db.execute("INSERT INTO saves(user_id,payload,updated_at) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET payload=excluded.payload,updated_at=excluded.updated_at", (user["id"], data.save, int(time.time())))
    return {"ok": True}

@app.post("/api/logout")
def logout(request: Request, response: Response):
    token = request.cookies.get(COOKIE)
    if token:
        with connect() as db:
            db.execute("DELETE FROM sessions WHERE token_hash=?", (token_digest(token),))
    response.delete_cookie(COOKIE, path="/", httponly=True, secure=os.getenv("COOKIE_SECURE", "1") == "1", samesite="lax")
    return {"ok": True}

@app.get("/api/leaderboard")
def leaderboard(metric: str = "rub"):
    if metric not in {"rub", "btc", "eggs"}:
        raise HTTPException(400, "Неизвестный тип рейтинга")
    entries = []
    with connect() as db:
        rows = db.execute("SELECT users.username, saves.payload FROM saves JOIN users ON users.id=saves.user_id").fetchall()
    for row in rows:
        try:
            save = json.loads(row["payload"])
            score = float(save.get(metric, 0) or 0)
            if score < 0:
                continue
            entries.append({"username": row["username"], "score": score})
        except (ValueError, TypeError, json.JSONDecodeError):
            continue
    entries.sort(key=lambda item: item["score"], reverse=True)
    return {"metric": metric, "entries": entries[:50]}


@app.get("/")
def index():
    return FileResponse("index.html")
