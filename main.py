import hashlib
import hmac
import logging
import mimetypes
import os
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, File, Header, HTTPException, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from jose import JWTError, jwt
from pydantic import BaseModel, Field
from sqlalchemy import inspect, text, func
from sqlmodel import Session, SQLModel, create_engine, select

from models import (
    Attachment, Channel, ChannelPermission, ChannelType, DM, DMMessage, DMReaction, Friend,
    FriendStatus, Message, MessageReaction, Role, Server, ServerAsset, ServerInvite,
    ServerMember, ServerWebhook, RpcCredential, User, UserRole, UserStatus
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("bazcord")

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./bazcord.db")
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)
engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {},
    pool_pre_ping=True,
)
JWT_SECRET = os.getenv("JWT_SECRET")
if not JWT_SECRET:
    raise RuntimeError("JWT_SECRET environment variable is required")
ALGORITHM = "HS256"

UPLOAD_DIR = Path(os.getenv("UPLOAD_DIR", "uploads"))
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
MAX_UPLOAD_SIZE = 12 * 1024 * 1024
ALLOWED_UPLOAD_TYPES = {
    "image/png", "image/jpeg", "image/webp", "image/gif", "image/avif",
    "application/pdf", "text/plain", "application/zip",
    "audio/mpeg", "video/mp4"
}
PROFILE_FONTS = {"sans", "rounded", "serif", "mono", "display"}
PROFILE_DECORATIONS = {"none", "sparkle", "crown", "orbit", "flower"}
PROFILE_EFFECTS = {"none", "glow", "gradient", "aurora"}


def migrate_columns():
    additions = {
        "users": {
            "game_activity": "VARCHAR(100)",
            "activity_enabled": "BOOLEAN DEFAULT FALSE NOT NULL",
            "display_name": "VARCHAR(48)",
            "banner_url": "VARCHAR(600)",
            "pronouns": "VARCHAR(40)",
            "name_font": "VARCHAR(24) DEFAULT 'sans' NOT NULL",
            "decoration": "VARCHAR(24) DEFAULT 'none' NOT NULL",
            "profile_effect": "VARCHAR(24) DEFAULT 'none' NOT NULL",
            "accent_color": "VARCHAR(7) DEFAULT '#5865f2' NOT NULL",
        },
        "servers": {
            "description": "VARCHAR(500)",
            "community_enabled": "BOOLEAN DEFAULT FALSE NOT NULL",
            "community_tag": "VARCHAR(24)",
        },
        "channels": {"topic": "VARCHAR(300)"},
        "roles": {"position": "INTEGER DEFAULT 0 NOT NULL"},
        "messages": {
            "reply_to_id": "INTEGER",
            "pinned": "BOOLEAN DEFAULT FALSE NOT NULL",
            "edited_at": "TIMESTAMP",
        },
        "dm_messages": {
            "reply_to_id": "INTEGER",
            "edited_at": "TIMESTAMP",
        },
    }
    with engine.begin() as connection:
        inspector = inspect(connection)
        existing_tables = set(inspector.get_table_names())
        for table_name, columns_to_add in additions.items():
            if table_name not in existing_tables:
                continue
            existing_columns = {column["name"] for column in inspector.get_columns(table_name)}
            for column_name, declaration in columns_to_add.items():
                if column_name not in existing_columns:
                    connection.execute(text(
                        "ALTER TABLE " + table_name + " ADD COLUMN " + column_name + " " + declaration
                    ))


@asynccontextmanager
async def lifespan(app: FastAPI):
    SQLModel.metadata.create_all(engine)
    migrate_columns()
    yield


app = FastAPI(title="BazCord API", version="3.0.0", lifespan=lifespan)
cors_origins = [item.strip() for item in os.getenv("CORS_ORIGINS", "*").split(",") if item.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins or ["*"],
    allow_credentials=cors_origins != ["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)
app.mount("/uploads", StaticFiles(directory=str(UPLOAD_DIR)), name="uploads")


def get_session():
    with Session(engine) as session:
        yield session


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 310000).hex()
    return salt + "$" + digest


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, expected = stored.split("$", 1)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 310000).hex()
        return hmac.compare_digest(actual, expected)
    except ValueError:
        return False


def create_token(user_id: int) -> str:
    now = datetime.now(timezone.utc)
    payload = {"sub": str(user_id), "iat": now, "exp": now + timedelta(days=7)}
    return jwt.encode(payload, JWT_SECRET, algorithm=ALGORITHM)


def user_from_token(access_token: str, session: Session) -> User:
    try:
        payload = jwt.decode(access_token, JWT_SECRET, algorithms=[ALGORITHM])
        user_id = int(payload["sub"])
    except (JWTError, ValueError, KeyError):
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    user = session.get(User, user_id)
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    return user


def current_user(
    authorization: Optional[str] = Header(default=None),
    session: Session = Depends(get_session),
):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Authorization required")
    return user_from_token(authorization[7:], session)


def public_user(user: User) -> dict:
    return {
        "id": user.id, "username": user.username, "tag": user.tag,
        "display_name": user.display_name, "avatar_url": user.avatar_url,
        "banner_url": user.banner_url, "pronouns": user.pronouns,
        "bio": user.bio, "name_font": user.name_font or "sans",
        "decoration": user.decoration or "none",
        "profile_effect": user.profile_effect or "none",
        "accent_color": user.accent_color or "#5865f2",
        "status": user.status.value if isinstance(user.status, UserStatus) else str(user.status),
        "game_activity": user.game_activity if user.activity_enabled else None,
        "activity_enabled": bool(user.activity_enabled),
    }


def require_server_member(session: Session, server_id: int, user_id: int):
    membership = session.exec(select(ServerMember).where(
        ServerMember.server_id == server_id, ServerMember.user_id == user_id
    )).first()
    if not membership:
        raise HTTPException(status_code=403, detail="Not a server member")
    return membership


def require_server_owner(session: Session, server_id: int, user_id: int):
    server = session.get(Server, server_id)
    if not server:
        raise HTTPException(status_code=404, detail="Server not found")
    if server.owner_id != user_id:
        raise HTTPException(status_code=403, detail="Only the server owner can do this")
    return server


def has_server_permission(session: Session, server_id: int, user_id: int, permission: str, channel_id: Optional[int] = None) -> bool:
    server = session.get(Server, server_id)
    if not server:
        return False
    if server.owner_id == user_id:
        return True
    member = session.exec(select(ServerMember).where(
        ServerMember.server_id == server_id, ServerMember.user_id == user_id
    )).first()
    if not member:
        return False
    assigned = session.exec(select(UserRole).where(UserRole.user_id == user_id)).all()
    assigned_ids = {row.role_id for row in assigned}
    roles = session.exec(select(Role).where(Role.server_id == server_id)).all()
    member_roles = [role for role in roles if role.name == "@everyone" or role.id in assigned_ids]
    base_allowed = any(bool((role.permissions or {}).get(permission, False)) for role in member_roles)
    if channel_id is None:
        return base_allowed
    overwrites = session.exec(select(ChannelPermission).where(
        ChannelPermission.channel_id == channel_id,
        ChannelPermission.role_id.in_([role.id for role in member_roles])
    )).all() if member_roles else []
    denied = any(bool((row.deny or {}).get(permission, False)) for row in overwrites)
    if denied:
        return False
    allowed = any(bool((row.allow or {}).get(permission, False)) for row in overwrites)
    return allowed or base_allowed


def require_permission(session: Session, channel: Channel, user_id: int, permission: str):
    if not has_server_permission(session, channel.server_id, user_id, permission, channel.id):
        raise HTTPException(status_code=403, detail="Недостаточно прав для этого действия")


def require_channel(session: Session, channel_id: int, user_id: int):
    channel = session.get(Channel, channel_id)
    if not channel:
        raise HTTPException(status_code=404, detail="Channel not found")
    require_server_member(session, channel.server_id, user_id)
    return channel


def require_dm(session: Session, dm_id: int, user_id: int):
    dm = session.get(DM, dm_id)
    if not dm or user_id not in (dm.user1_id, dm.user2_id):
        raise HTTPException(status_code=404, detail="DM not found")
    return dm


def validate_image_url(value: Optional[str], field_name: str):
    if value is None or value == "":
        return None
    value = value.strip()
    if len(value) > 600 or not value.startswith(("https://", "http://", "/uploads/")):
        raise HTTPException(status_code=422, detail=field_name + " must be an http(s) URL or an uploaded file")
    return value


def file_payload(file: Attachment) -> dict:
    return {
        "id": file.id, "filename": file.filename, "url": file.file_url,
        "content_type": file.content_type, "size": file.size,
    }


def serialize_message(session: Session, message, author: User, is_dm: bool = False, viewer_id: Optional[int] = None) -> dict:
    if is_dm:
        attachments = session.exec(select(Attachment).where(Attachment.dm_message_id == message.id)).all()
        reaction_rows = session.exec(select(DMReaction).where(DMReaction.dm_message_id == message.id)).all()
    else:
        attachments = session.exec(select(Attachment).where(Attachment.message_id == message.id)).all()
        reaction_rows = session.exec(select(MessageReaction).where(MessageReaction.message_id == message.id)).all()

    grouped = {}
    for reaction in reaction_rows:
        grouped.setdefault(reaction.emoji, set()).add(reaction.user_id)

    reply = None
    if message.reply_to_id:
        parent_type = DMMessage if is_dm else Message
        parent = session.get(parent_type, message.reply_to_id)
        if parent:
            parent_author = session.get(User, parent.user_id)
            reply = {
                "id": parent.id,
                "content": parent.content[:180],
                "username": parent_author.username if parent_author else "unknown",
            }

    return {
        "id": message.id,
        "content": message.content,
        "user": public_user(author),
        "created_at": message.created_at.isoformat(),
        "edited_at": message.edited_at.isoformat() if message.edited_at else None,
        "pinned": bool(getattr(message, "pinned", False)),
        "reply": reply,
        "attachments": [file_payload(item) for item in attachments],
        "reactions": [
            {"emoji": emoji, "count": len(ids), "users": sorted(ids), "me": viewer_id is not None and viewer_id in ids}
            for emoji, ids in grouped.items()
        ],
    }


class Hub:
    def __init__(self):
        self.user_sockets = {}
        self.socket_users = {}
        self.voice_rooms = {}
        self.dm_call_rooms = {}

    async def connect(self, websocket: WebSocket, user_id: int):
        await websocket.accept()
        self.user_sockets.setdefault(user_id, set()).add(websocket)
        self.socket_users[websocket] = user_id

    def disconnect(self, websocket: WebSocket):
        user_id = self.socket_users.pop(websocket, None)
        if user_id is None:
            return
        sockets = self.user_sockets.get(user_id, set())
        sockets.discard(websocket)
        if not sockets:
            self.user_sockets.pop(user_id, None)
        for dm_id, room in list(self.dm_call_rooms.items()):
            if room.get(user_id) is websocket:
                room.pop(user_id, None)
                for peer in list(room.values()):
                    try:
                        import asyncio
                        asyncio.create_task(peer.send_json({"event":"dm_call_user_left","dm_id":dm_id,"user_id":user_id}))
                    except RuntimeError:
                        logger.debug("DM call peer notification skipped during shutdown")
                if not room:
                    self.dm_call_rooms.pop(dm_id, None)
        for channel_id, room in list(self.voice_rooms.items()):
            if room.get(user_id) is websocket:
                room.pop(user_id, None)
                for peer in list(room.values()):
                    try:
                        import asyncio
                        asyncio.create_task(peer.send_json({
                            "event": "voice_user_left", "channel_id": channel_id, "user_id": user_id
                        }))
                    except RuntimeError:
                        logger.debug("Voice peer notification skipped during shutdown")
                if not room:
                    self.voice_rooms.pop(channel_id, None)

    async def send_user(self, user_id: int, payload: dict):
        for websocket in list(self.user_sockets.get(user_id, set())):
            try:
                await websocket.send_json(payload)
            except Exception as exc:
                logger.debug("Removing stale websocket: %s", type(exc).__name__)
                self.disconnect(websocket)

    async def broadcast(self, user_ids, payload: dict):
        for user_id in set(user_ids):
            await self.send_user(user_id, payload)


hub = Hub()


async def broadcast_channel(session: Session, channel: Channel, payload: dict):
    members = session.exec(select(ServerMember).where(ServerMember.server_id == channel.server_id)).all()
    await hub.broadcast({member.user_id for member in members}, payload)


class RegisterInput(BaseModel):
    username: str = Field(min_length=3, max_length=32, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=8, max_length=128)


class LoginInput(BaseModel):
    username: str
    password: str


class PasswordChangeInput(BaseModel):
    current_password: str = Field(min_length=8, max_length=128)
    new_password: str = Field(min_length=8, max_length=128)


class ServerInput(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    icon_url: Optional[str] = None
    description: Optional[str] = Field(default=None, max_length=500)


class ServerUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=100)
    icon_url: Optional[str] = Field(default=None, max_length=600)
    description: Optional[str] = Field(default=None, max_length=500)


class ChannelInput(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    type: ChannelType = ChannelType.TEXT
    topic: Optional[str] = Field(default=None, max_length=300)


class ChannelUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=100)
    topic: Optional[str] = Field(default=None, max_length=300)


class RoleInput(BaseModel):
    name: str = Field(min_length=1, max_length=50)
    color: str = Field(default="#99aab5", pattern=r"^#[0-9a-fA-F]{6}$")
    permissions: dict[str, bool] = Field(default_factory=dict)


class RoleUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=50)
    color: Optional[str] = Field(default=None, pattern=r"^#[0-9a-fA-F]{6}$")
    permissions: Optional[dict[str, bool]] = None


class ChannelPermissionInput(BaseModel):
    role_id: int
    allow: dict[str, bool] = Field(default_factory=dict)
    deny: dict[str, bool] = Field(default_factory=dict)


class WebhookInput(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    channel_id: int


class WebhookMessageInput(BaseModel):
    content: str = Field(min_length=1, max_length=2000)


class CommunityInput(BaseModel):
    enabled: bool
    tag: Optional[str] = Field(default=None, min_length=3, max_length=24, pattern=r"^[a-z0-9-]+$")


class AssetInput(BaseModel):
    name: str = Field(min_length=2, max_length=32, pattern=r"^[A-Za-z0-9_]+$")
    url: str = Field(min_length=1, max_length=600)
    asset_type: str = Field(default="emoji", pattern=r"^(emoji|sticker)$")


class ActivityInput(BaseModel):
    enabled: bool
    activity: Optional[str] = Field(default=None, max_length=100)


class RpcActivityInput(BaseModel):
    activity: Optional[str] = Field(default=None, max_length=100)


class FriendInput(BaseModel):
    username: str = Field(min_length=3, max_length=32)


class AcceptFriendInput(BaseModel):
    request_id: int


class ProfileInput(BaseModel):
    username: Optional[str] = Field(default=None, min_length=3, max_length=32, pattern=r"^[A-Za-z0-9_.-]+$")
    display_name: Optional[str] = Field(default=None, max_length=48)
    avatar_url: Optional[str] = Field(default=None, max_length=600)
    banner_url: Optional[str] = Field(default=None, max_length=600)
    pronouns: Optional[str] = Field(default=None, max_length=40)
    bio: Optional[str] = Field(default=None, max_length=500)
    name_font: Optional[str] = None
    decoration: Optional[str] = None
    profile_effect: Optional[str] = None
    accent_color: Optional[str] = Field(default=None, pattern=r"^#[0-9a-fA-F]{6}$")
    status: Optional[UserStatus] = None


class MessageInput(BaseModel):
    content: str = Field(default="", max_length=4000)
    reply_to_id: Optional[int] = None
    attachments: list[dict] = Field(default_factory=list, max_length=8)


class MessageEdit(BaseModel):
    content: str = Field(min_length=1, max_length=4000)


class ReactionInput(BaseModel):
    emoji: str = Field(min_length=1, max_length=32)


class InviteInput(BaseModel):
    max_uses: Optional[int] = Field(default=None, ge=1, le=500)
    expires_hours: Optional[int] = Field(default=None, ge=1, le=720)


def add_attachments(session: Session, rows: list[dict], message_id: Optional[int] = None, dm_message_id: Optional[int] = None):
    result = []
    for row in rows:
        url = str(row.get("url", ""))
        allowed_upload = url.startswith("/uploads/")
        if not allowed_upload or ".." in url:
            raise HTTPException(status_code=422, detail="Attachment must be uploaded through BazCord")
        filename = str(row.get("filename", "file"))[:255]
        content_type = str(row.get("content_type", "application/octet-stream"))[:100]
        size = int(row.get("size", 0))
        if size < 0 or size > MAX_UPLOAD_SIZE:
            raise HTTPException(status_code=422, detail="Invalid attachment size")
        attachment = Attachment(
            message_id=message_id, dm_message_id=dm_message_id,
            filename=filename, file_url=url, content_type=content_type, size=size,
        )
        session.add(attachment)
        result.append(attachment)
    return result


@app.post("/register")
def register(data: RegisterInput, session: Session = Depends(get_session)):
    username = data.username.strip()
    if session.exec(select(User).where(User.username == username)).first():
        raise HTTPException(status_code=409, detail="Username already exists")
    user = User(username=username, tag=f"{secrets.randbelow(10000):04d}", password_hash=hash_password(data.password))
    session.add(user)
    session.commit()
    session.refresh(user)
    return {"access_token": create_token(user.id), "token_type": "bearer", "user": public_user(user)}


@app.post("/login")
def login(data: LoginInput, session: Session = Depends(get_session)):
    user = session.exec(select(User).where(User.username == data.username)).first()
    if not user or not verify_password(data.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Incorrect username or password")
    return {"access_token": create_token(user.id), "token_type": "bearer", "user": public_user(user)}


@app.post("/change-password")
def change_password(data: PasswordChangeInput, user: User = Depends(current_user), session: Session = Depends(get_session)):
    if not verify_password(data.current_password, user.password_hash):
        raise HTTPException(status_code=400, detail="Текущий пароль указан неверно")
    if data.current_password == data.new_password:
        raise HTTPException(status_code=422, detail="Новый пароль должен отличаться от текущего")
    user.password_hash = hash_password(data.new_password)
    session.add(user)
    session.commit()
    return {"success": True, "message": "Пароль успешно изменён"}


@app.get("/me")
def get_me(user: User = Depends(current_user)):
    return public_user(user)


@app.patch("/me")
def update_me(data: ProfileInput, user: User = Depends(current_user), session: Session = Depends(get_session)):
    changes = data.model_dump(exclude_unset=True)
    if changes.get("username"):
        new_username = changes["username"].strip()
        existing = session.exec(select(User).where(User.username == new_username, User.id != user.id)).first()
        if existing:
            raise HTTPException(status_code=409, detail="That @username is already taken")
        changes["username"] = new_username
    for key in ("avatar_url", "banner_url"):
        if key in changes:
            changes[key] = validate_image_url(changes[key], key)
    if "name_font" in changes and changes["name_font"] not in PROFILE_FONTS:
        raise HTTPException(status_code=422, detail="Unsupported nickname font")
    if "decoration" in changes and changes["decoration"] not in PROFILE_DECORATIONS:
        raise HTTPException(status_code=422, detail="Unsupported profile decoration")
    if "profile_effect" in changes and changes["profile_effect"] not in PROFILE_EFFECTS:
        raise HTTPException(status_code=422, detail="Unsupported profile effect")
    for key, value in changes.items():
        setattr(user, key, value)
    session.add(user)
    session.commit()
    session.refresh(user)
    return public_user(user)


def detect_image_type(data: bytes) -> Optional[str]:
    """Identify common image formats from their signatures, not the browser MIME hint."""
    if data.startswith(bytes.fromhex("89504e470d0a1a0a")):
        return "image/png"
    if data.startswith(bytes.fromhex("ffd8ff")):
        return "image/jpeg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    if len(data) >= 16 and data[4:8] == b"ftyp" and (b"avif" in data[8:64] or b"avis" in data[8:64]):
        return "image/avif"
    return None


@app.post("/upload")
async def upload_file(file: UploadFile = File(...), user: User = Depends(current_user)):
    declared_type = (file.content_type or mimetypes.guess_type(file.filename or "")[0] or "").lower()
    data = await file.read(MAX_UPLOAD_SIZE + 1)
    if not data:
        raise HTTPException(status_code=400, detail="Empty file")
    if len(data) > MAX_UPLOAD_SIZE:
        raise HTTPException(status_code=413, detail="Maximum file size is 12 MB")

    image_type = detect_image_type(data)
    if image_type:
        content_type = image_type
    elif declared_type in ALLOWED_UPLOAD_TYPES and not declared_type.startswith("image/"):
        content_type = declared_type
    else:
        raise HTTPException(status_code=415, detail="Формат не поддерживается.")

    safe_suffixes = {
        "image/png": ".png", "image/jpeg": ".jpg", "image/webp": ".webp",
        "image/gif": ".gif", "image/avif": ".avif",
        "application/pdf": ".pdf", "text/plain": ".txt", "application/zip": ".zip",
        "audio/mpeg": ".mp3", "video/mp4": ".mp4",
    }
    suffix = safe_suffixes[content_type]
    filename = Path(file.filename or "file").name[:255]

    # Single-service mode: files live alongside the FastAPI app on Render.
    # Render Free has ephemeral storage; this is intentionally simple for the prototype.
    stored_name = secrets.token_hex(16) + suffix
    (UPLOAD_DIR / stored_name).write_bytes(data)
    return {
        "url": "/uploads/" + stored_name,
        "filename": filename,
        "content_type": content_type,
        "size": len(data),
        "deduplicated": False,
    }

@app.get("/users/{username}")
def get_public_profile(username: str, session: Session = Depends(get_session)):
    user = session.exec(select(User).where(User.username == username)).first()
    if not user:
        raise HTTPException(status_code=404, detail="Profile not found")
    return public_user(user)


@app.get("/friends")
def get_friends(user: User = Depends(current_user), session: Session = Depends(get_session)):
    rows = session.exec(select(Friend).where((Friend.user_id == user.id) | (Friend.friend_id == user.id))).all()
    result = []
    for row in rows:
        other_id = row.friend_id if row.user_id == user.id else row.user_id
        other = session.get(User, other_id)
        if other:
            result.append({
                "request_id": row.id, "status": row.status.value,
                "direction": "outgoing" if row.user_id == user.id else "incoming",
                "user": public_user(other),
            })
    return result


@app.post("/friends/request")
def request_friend(data: FriendInput, user: User = Depends(current_user), session: Session = Depends(get_session)):
    target = session.exec(select(User).where(User.username == data.username)).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    if target.id == user.id:
        raise HTTPException(status_code=400, detail="You cannot add yourself")
    existing = session.exec(select(Friend).where(
        ((Friend.user_id == user.id) & (Friend.friend_id == target.id))
        | ((Friend.user_id == target.id) & (Friend.friend_id == user.id))
    )).first()
    if existing:
        if existing.status == FriendStatus.PENDING and existing.user_id == target.id:
            existing.status = FriendStatus.ACCEPTED
            session.add(existing)
            session.commit()
            return {"success": True, "accepted": True}
        raise HTTPException(status_code=409, detail="Friend relationship already exists")
    relation = Friend(user_id=user.id, friend_id=target.id)
    session.add(relation)
    session.commit()
    session.refresh(relation)
    return {"success": True, "request_id": relation.id}


@app.post("/friends/accept")
def accept_friend(data: AcceptFriendInput, user: User = Depends(current_user), session: Session = Depends(get_session)):
    relation = session.get(Friend, data.request_id)
    if not relation:
        raise HTTPException(status_code=404, detail="Request not found")
    if relation.friend_id != user.id:
        raise HTTPException(status_code=403, detail="This request is not yours")
    if relation.status != FriendStatus.PENDING:
        raise HTTPException(status_code=409, detail="Request already processed")
    relation.status = FriendStatus.ACCEPTED
    session.add(relation)
    session.commit()
    return {"success": True}


@app.delete("/friends/{request_id}")
def delete_friend(request_id: int, user: User = Depends(current_user), session: Session = Depends(get_session)):
    relation = session.get(Friend, request_id)
    if not relation:
        raise HTTPException(status_code=404, detail="Relationship not found")
    if user.id not in (relation.user_id, relation.friend_id):
        raise HTTPException(status_code=403, detail="Forbidden")
    session.delete(relation)
    session.commit()
    return {"success": True}


@app.get("/dms")
def list_dms(user: User = Depends(current_user), session: Session = Depends(get_session)):
    rows = session.exec(select(DM).where((DM.user1_id == user.id) | (DM.user2_id == user.id))).all()
    result = []
    for dm in rows:
        other = session.get(User, dm.user2_id if dm.user1_id == user.id else dm.user1_id)
        if not other:
            continue
        last = session.exec(select(DMMessage).where(DMMessage.dm_id == dm.id).order_by(DMMessage.id.desc()).limit(1)).first()
        result.append({"id": dm.id, "user": public_user(other), "last_message": last.content[:120] if last else "", "updated_at": last.created_at.isoformat() if last else dm.created_at.isoformat()})
    return sorted(result, key=lambda row: row["updated_at"], reverse=True)


@app.post("/dm/{friend_id}")
def create_dm(friend_id: int, user: User = Depends(current_user), session: Session = Depends(get_session)):
    if friend_id == user.id:
        raise HTTPException(status_code=400, detail="Invalid recipient")
    relation = session.exec(select(Friend).where(
        Friend.status == FriendStatus.ACCEPTED,
        ((Friend.user_id == user.id) & (Friend.friend_id == friend_id))
        | ((Friend.user_id == friend_id) & (Friend.friend_id == user.id))
    )).first()
    if not relation:
        raise HTTPException(status_code=403, detail="You must be friends first")
    first_id, second_id = sorted((user.id, friend_id))
    dm = session.exec(select(DM).where(DM.user1_id == first_id, DM.user2_id == second_id)).first()
    if not dm:
        dm = DM(user1_id=first_id, user2_id=second_id)
        session.add(dm)
        session.commit()
        session.refresh(dm)
    return {"id": dm.id}


@app.get("/dm/{dm_id}/messages")
def get_dm_messages(dm_id: int, limit: int = 75, user: User = Depends(current_user), session: Session = Depends(get_session)):
    require_dm(session, dm_id, user.id)
    rows = session.exec(select(DMMessage).where(DMMessage.dm_id == dm_id).order_by(DMMessage.id.desc()).limit(max(1, min(limit, 100)))).all()
    return [serialize_message(session, row, session.get(User, row.user_id), True, user.id) for row in reversed(rows)]


@app.post("/dm/{dm_id}/messages")
async def create_dm_message(dm_id: int, data: MessageInput, user: User = Depends(current_user), session: Session = Depends(get_session)):
    dm = require_dm(session, dm_id, user.id)
    if not data.content.strip() and not data.attachments:
        raise HTTPException(status_code=400, detail="Message is empty")
    if data.reply_to_id:
        parent = session.get(DMMessage, data.reply_to_id)
        if not parent or parent.dm_id != dm_id:
            raise HTTPException(status_code=404, detail="Reply target not found")
    message = DMMessage(dm_id=dm_id, user_id=user.id, content=data.content.strip(), reply_to_id=data.reply_to_id)
    session.add(message)
    session.commit()
    session.refresh(message)
    add_attachments(session, data.attachments, dm_message_id=message.id)
    session.commit()
    payload = {"event": "new_dm_message", "dm_id": dm_id, "message": serialize_message(session, message, session.get(User, message.user_id), True, user.id)}
    await hub.broadcast({dm.user1_id, dm.user2_id}, payload)
    return payload["message"]


@app.patch("/dm/{dm_id}/messages/{message_id}")
async def edit_dm_message(dm_id: int, message_id: int, data: MessageEdit, user: User = Depends(current_user), session: Session = Depends(get_session)):
    require_dm(session, dm_id, user.id)
    message = session.get(DMMessage, message_id)
    if not message or message.dm_id != dm_id:
        raise HTTPException(status_code=404, detail="Message not found")
    if message.user_id != user.id:
        raise HTTPException(status_code=403, detail="You can only edit your own messages")
    message.content = data.content.strip()
    message.edited_at = datetime.now(timezone.utc)
    session.add(message)
    session.commit()
    session.refresh(message)
    payload = {"event": "dm_message_updated", "dm_id": dm_id, "message": serialize_message(session, message, session.get(User, message.user_id), True, user.id)}
    dm = session.get(DM, dm_id)
    await hub.broadcast({dm.user1_id, dm.user2_id}, payload)
    return payload["message"]


@app.delete("/dm/{dm_id}/messages/{message_id}")
async def delete_dm_message(dm_id: int, message_id: int, user: User = Depends(current_user), session: Session = Depends(get_session)):
    dm = require_dm(session, dm_id, user.id)
    message = session.get(DMMessage, message_id)
    if not message or message.dm_id != dm_id:
        raise HTTPException(status_code=404, detail="Message not found")
    if message.user_id != user.id:
        raise HTTPException(status_code=403, detail="You can only delete your own messages")
    for child in session.exec(select(DMMessage).where(DMMessage.reply_to_id == message_id)).all():
        child.reply_to_id = None
        session.add(child)
    for attachment in session.exec(select(Attachment).where(Attachment.dm_message_id == message_id)).all():
        session.delete(attachment)
    for reaction in session.exec(select(DMReaction).where(DMReaction.dm_message_id == message_id)).all():
        session.delete(reaction)
    session.delete(message)
    session.commit()
    await hub.broadcast({dm.user1_id, dm.user2_id}, {"event": "dm_message_deleted", "dm_id": dm_id, "message_id": message_id})
    return {"success": True}


@app.post("/dm/{dm_id}/messages/{message_id}/reactions")
async def react_dm_message(dm_id: int, message_id: int, data: ReactionInput, user: User = Depends(current_user), session: Session = Depends(get_session)):
    dm = require_dm(session, dm_id, user.id)
    message = session.get(DMMessage, message_id)
    if not message or message.dm_id != dm_id:
        raise HTTPException(status_code=404, detail="Message not found")
    existing = session.exec(select(DMReaction).where(
        DMReaction.dm_message_id == message_id, DMReaction.user_id == user.id, DMReaction.emoji == data.emoji
    )).first()
    if existing:
        session.delete(existing)
    else:
        session.add(DMReaction(dm_message_id=message_id, user_id=user.id, emoji=data.emoji))
    session.commit()
    payload = {"event": "dm_message_updated", "dm_id": dm_id, "message": serialize_message(session, message, session.get(User, message.user_id), True, user.id)}
    await hub.broadcast({dm.user1_id, dm.user2_id}, payload)
    return payload["message"]


@app.get("/servers")
def get_servers(user: User = Depends(current_user), session: Session = Depends(get_session)):
    memberships = session.exec(select(ServerMember).where(ServerMember.user_id == user.id)).all()
    result = []
    for membership in memberships:
        server = session.get(Server, membership.server_id)
        if server:
            result.append({"id": server.id, "name": server.name, "icon_url": server.icon_url, "owner_id": server.owner_id})
    return result


@app.post("/servers")
def create_server(data: ServerInput, user: User = Depends(current_user), session: Session = Depends(get_session)):
    server = Server(name=data.name.strip(), owner_id=user.id, icon_url=validate_image_url(data.icon_url, "icon_url"), description=data.description)
    session.add(server)
    session.commit()
    session.refresh(server)
    session.add(ServerMember(server_id=server.id, user_id=user.id))
    session.add(Role(server_id=server.id, name="@everyone", permissions={"view_channels": True, "send_messages": True, "connect_voice": True}))
    session.add(Channel(server_id=server.id, name="general", type=ChannelType.TEXT, topic="Главное место для общения", position=0))
    session.add(Channel(server_id=server.id, name="media", type=ChannelType.TEXT, topic="Картинки и файлы", position=1))
    session.add(Channel(server_id=server.id, name="General", type=ChannelType.VOICE, position=2))
    session.commit()
    return {"id": server.id, "name": server.name, "icon_url": server.icon_url}


@app.get("/servers/{server_id}")
def get_server(server_id: int, user: User = Depends(current_user), session: Session = Depends(get_session)):
    require_server_member(session, server_id, user.id)
    server = session.get(Server, server_id)
    channels = session.exec(select(Channel).where(Channel.server_id == server_id).order_by(Channel.position)).all()
    memberships = session.exec(select(ServerMember).where(ServerMember.server_id == server_id)).all()
    members = [public_user(member_user) for membership in memberships if (member_user := session.get(User, membership.user_id))]
    roles = session.exec(select(Role).where(Role.server_id == server_id).order_by(Role.position)).all()
    assets = session.exec(select(ServerAsset).where(ServerAsset.server_id == server_id)).all()
    return {
        "id": server.id, "name": server.name, "description": server.description,
        "icon_url": server.icon_url, "owner_id": server.owner_id,
        "community_enabled": server.community_enabled, "community_tag": server.community_tag,
        "channels": [{"id": c.id, "name": c.name, "type": c.type.value, "topic": c.topic, "position": c.position,
                      "permissions": has_server_permission(session, server_id, user.id, "view_channels", c.id)} for c in channels if has_server_permission(session, server_id, user.id, "view_channels", c.id)],
        "members": members,
        "roles": [{"id": r.id, "name": r.name, "color": r.color, "permissions": r.permissions, "position": r.position} for r in roles],
        "assets": [{"id": a.id, "name": a.name, "type": a.asset_type, "url": a.url} for a in assets],
    }


@app.patch("/servers/{server_id}")
def update_server(server_id: int, data: ServerUpdate, user: User = Depends(current_user), session: Session = Depends(get_session)):
    server = require_server_owner(session, server_id, user.id)
    changes = data.model_dump(exclude_unset=True)
    if "icon_url" in changes:
        changes["icon_url"] = validate_image_url(changes["icon_url"], "icon_url")
    for key, value in changes.items():
        setattr(server, key, value)
    session.add(server)
    session.commit()
    session.refresh(server)
    return {"id": server.id, "name": server.name, "description": server.description, "icon_url": server.icon_url}


@app.get("/servers/{server_id}/roles")
def list_roles(server_id: int, user: User = Depends(current_user), session: Session = Depends(get_session)):
    require_server_member(session, server_id, user.id)
    rows = session.exec(select(Role).where(Role.server_id == server_id).order_by(Role.position)).all()
    return [{"id": r.id, "name": r.name, "color": r.color, "permissions": r.permissions, "position": r.position} for r in rows]


@app.post("/servers/{server_id}/roles")
def create_role(server_id: int, data: RoleInput, user: User = Depends(current_user), session: Session = Depends(get_session)):
    require_server_owner(session, server_id, user.id)
    count = len(session.exec(select(Role).where(Role.server_id == server_id)).all())
    role = Role(server_id=server_id, name=data.name.strip(), color=data.color, permissions=data.permissions, position=count)
    session.add(role)
    session.commit()
    session.refresh(role)
    return {"id": role.id, "name": role.name, "color": role.color, "permissions": role.permissions, "position": role.position}


@app.patch("/roles/{role_id}")
def update_role(role_id: int, data: RoleUpdate, user: User = Depends(current_user), session: Session = Depends(get_session)):
    role = session.get(Role, role_id)
    if not role:
        raise HTTPException(status_code=404, detail="Role not found")
    require_server_owner(session, role.server_id, user.id)
    if role.name == "@everyone":
        raise HTTPException(status_code=400, detail="Нельзя изменить роль @everyone")
    for key, value in data.model_dump(exclude_unset=True).items():
        setattr(role, key, value)
    session.add(role)
    session.commit()
    return {"success": True}


@app.post("/roles/{role_id}/members/{member_id}")
def assign_role(role_id: int, member_id: int, user: User = Depends(current_user), session: Session = Depends(get_session)):
    role = session.get(Role, role_id)
    if not role:
        raise HTTPException(status_code=404, detail="Role not found")
    require_server_owner(session, role.server_id, user.id)
    require_server_member(session, role.server_id, member_id)
    existing = session.exec(select(UserRole).where(UserRole.role_id == role_id, UserRole.user_id == member_id)).first()
    if not existing:
        session.add(UserRole(role_id=role_id, user_id=member_id))
        session.commit()
    return {"success": True}


@app.delete("/roles/{role_id}/members/{member_id}")
def unassign_role(role_id: int, member_id: int, user: User = Depends(current_user), session: Session = Depends(get_session)):
    role = session.get(Role, role_id)
    if not role:
        raise HTTPException(status_code=404, detail="Role not found")
    require_server_owner(session, role.server_id, user.id)
    row = session.exec(select(UserRole).where(UserRole.role_id == role_id, UserRole.user_id == member_id)).first()
    if row:
        session.delete(row)
        session.commit()
    return {"success": True}


@app.delete("/roles/{role_id}")
def delete_role(role_id: int, user: User = Depends(current_user), session: Session = Depends(get_session)):
    role = session.get(Role, role_id)
    if not role:
        raise HTTPException(status_code=404, detail="Role not found")
    require_server_owner(session, role.server_id, user.id)
    if role.name == "@everyone":
        raise HTTPException(status_code=400, detail="Нельзя удалить роль @everyone")
    for row in session.exec(select(UserRole).where(UserRole.role_id == role_id)).all():
        session.delete(row)
    for row in session.exec(select(ChannelPermission).where(ChannelPermission.role_id == role_id)).all():
        session.delete(row)
    session.delete(role)
    session.commit()
    return {"success": True}


@app.get("/channels/{channel_id}/permissions")
def get_channel_permissions(channel_id: int, user: User = Depends(current_user), session: Session = Depends(get_session)):
    channel = require_channel(session, channel_id, user.id)
    require_server_owner(session, channel.server_id, user.id)
    rows = session.exec(select(ChannelPermission).where(ChannelPermission.channel_id == channel_id)).all()
    return [{"role_id": row.role_id, "allow": row.allow, "deny": row.deny} for row in rows]


@app.put("/channels/{channel_id}/permissions")
def set_channel_permissions(channel_id: int, data: ChannelPermissionInput, user: User = Depends(current_user), session: Session = Depends(get_session)):
    channel = require_channel(session, channel_id, user.id)
    require_server_owner(session, channel.server_id, user.id)
    role = session.get(Role, data.role_id)
    if not role or role.server_id != channel.server_id:
        raise HTTPException(status_code=404, detail="Role not found on this server")
    row = session.exec(select(ChannelPermission).where(
        ChannelPermission.channel_id == channel_id, ChannelPermission.role_id == role.id
    )).first()
    if not row:
        row = ChannelPermission(channel_id=channel_id, role_id=role.id)
    row.allow = data.allow
    row.deny = data.deny
    session.add(row)
    session.commit()
    return {"success": True}


@app.get("/servers/{server_id}/webhooks")
def list_webhooks(server_id: int, user: User = Depends(current_user), session: Session = Depends(get_session)):
    require_server_owner(session, server_id, user.id)
    rows = session.exec(select(ServerWebhook).where(ServerWebhook.server_id == server_id)).all()
    return [{"id": w.id, "name": w.name, "channel_id": w.channel_id, "created_at": w.created_at.isoformat()} for w in rows]


@app.post("/servers/{server_id}/webhooks")
def create_webhook(server_id: int, data: WebhookInput, user: User = Depends(current_user), session: Session = Depends(get_session)):
    require_server_owner(session, server_id, user.id)
    channel = session.get(Channel, data.channel_id)
    if not channel or channel.server_id != server_id or channel.type != ChannelType.TEXT:
        raise HTTPException(status_code=422, detail="Выбери текстовый канал этого сервера")
    secret = secrets.token_urlsafe(32)
    row = ServerWebhook(server_id=server_id, channel_id=channel.id, name=data.name.strip(),
                        token_hash=hashlib.sha256(secret.encode()).hexdigest(), created_by=user.id)
    session.add(row)
    session.commit()
    session.refresh(row)
    return {"id": row.id, "name": row.name, "channel_id": row.channel_id, "token": secret,
            "url": "/webhooks/" + str(row.id) + "/" + secret}


@app.delete("/webhooks/{webhook_id}")
def delete_webhook(webhook_id: int, user: User = Depends(current_user), session: Session = Depends(get_session)):
    row = session.get(ServerWebhook, webhook_id)
    if not row:
        raise HTTPException(status_code=404, detail="Webhook not found")
    require_server_owner(session, row.server_id, user.id)
    session.delete(row)
    session.commit()
    return {"success": True}


@app.post("/webhooks/{webhook_id}/{secret}")
async def execute_webhook(webhook_id: int, secret: str, data: WebhookMessageInput, session: Session = Depends(get_session)):
    row = session.get(ServerWebhook, webhook_id)
    digest = hashlib.sha256(secret.encode()).hexdigest()
    if not row or not hmac.compare_digest(row.token_hash, digest):
        raise HTTPException(status_code=404, detail="Webhook not found")
    channel = session.get(Channel, row.channel_id)
    if not channel:
        raise HTTPException(status_code=404, detail="Webhook channel not found")
    message = Message(channel_id=channel.id, user_id=row.created_by, content=data.content)
    session.add(message)
    session.commit()
    session.refresh(message)
    payload = {"event": "new_message", "channel_id": channel.id,
               "message": serialize_message(session, message, session.get(User, row.created_by))}
    await broadcast_channel(session, channel, payload)
    return {"success": True, "message_id": message.id}


@app.patch("/servers/{server_id}/community")
def update_community(server_id: int, data: CommunityInput, user: User = Depends(current_user), session: Session = Depends(get_session)):
    server = require_server_owner(session, server_id, user.id)
    if data.enabled:
        tag = (data.tag or "").strip().lower()
        if not tag:
            raise HTTPException(status_code=422, detail="Укажи тег сообщества")
        existing = session.exec(select(Server).where(Server.community_tag == tag, Server.id != server_id)).first()
        if existing:
            raise HTTPException(status_code=409, detail="Этот тег уже занят")
        server.community_enabled = True
        server.community_tag = tag
    else:
        server.community_enabled = False
        server.community_tag = None
    session.add(server)
    session.commit()
    return {"enabled": server.community_enabled, "tag": server.community_tag}


@app.post("/community/{tag}/join")
def join_community(tag: str, user: User = Depends(current_user), session: Session = Depends(get_session)):
    server = session.exec(select(Server).where(Server.community_enabled == True, Server.community_tag == tag.lower())).first()
    if not server:
        raise HTTPException(status_code=404, detail="Сообщество не найдено")
    membership = session.exec(select(ServerMember).where(ServerMember.server_id == server.id, ServerMember.user_id == user.id)).first()
    if not membership:
        session.add(ServerMember(server_id=server.id, user_id=user.id))
        session.commit()
    return {"success": True, "server_id": server.id, "server_name": server.name}


@app.post("/servers/{server_id}/assets")
def create_server_asset(server_id: int, data: AssetInput, user: User = Depends(current_user), session: Session = Depends(get_session)):
    require_server_owner(session, server_id, user.id)
    url = validate_image_url(data.url, "url")
    if not url or not url.startswith("/uploads/"):
        raise HTTPException(status_code=422, detail="Загрузи изображение через BazCord")
    existing = session.exec(select(ServerAsset).where(ServerAsset.server_id == server_id, ServerAsset.asset_type == data.asset_type, ServerAsset.name == data.name)).first()
    if existing:
        raise HTTPException(status_code=409, detail="Это имя уже занято на сервере")
    count = len(session.exec(select(ServerAsset).where(ServerAsset.server_id == server_id, ServerAsset.asset_type == data.asset_type)).all())
    if count >= (50 if data.asset_type == "emoji" else 25):
        raise HTTPException(status_code=409, detail="Достигнут лимит пользовательских ресурсов")
    row = ServerAsset(server_id=server_id, name=data.name, asset_type=data.asset_type, url=url, created_by=user.id)
    session.add(row)
    session.commit()
    session.refresh(row)
    return {"id": row.id, "name": row.name, "type": row.asset_type, "url": row.url}


@app.delete("/assets/{asset_id}")
def delete_server_asset(asset_id: int, user: User = Depends(current_user), session: Session = Depends(get_session)):
    row = session.get(ServerAsset, asset_id)
    if not row:
        raise HTTPException(status_code=404, detail="Asset not found")
    require_server_owner(session, row.server_id, user.id)
    session.delete(row)
    session.commit()
    return {"success": True}


@app.post("/me/rpc-token")
def create_rpc_token(user: User = Depends(current_user), session: Session = Depends(get_session)):
    for old in session.exec(select(RpcCredential).where(RpcCredential.user_id == user.id)).all():
        session.delete(old)
    token = secrets.token_urlsafe(32)
    session.add(RpcCredential(user_id=user.id, token_hash=hashlib.sha256(token.encode()).hexdigest()))
    session.commit()
    return {"token": token, "warning": "Сохрани ключ сейчас: повторно показать его нельзя."}


@app.delete("/me/rpc-token")
def revoke_rpc_token(user: User = Depends(current_user), session: Session = Depends(get_session)):
    for row in session.exec(select(RpcCredential).where(RpcCredential.user_id == user.id)).all():
        session.delete(row)
    user.activity_enabled = False
    user.game_activity = None
    session.add(user)
    session.commit()
    return {"success": True}


@app.patch("/rpc/activity")
async def rpc_update_activity(data: RpcActivityInput, authorization: Optional[str] = Header(default=None), session: Session = Depends(get_session)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="RPC token required")
    token_hash = hashlib.sha256(authorization[7:].encode()).hexdigest()
    credential = session.exec(select(RpcCredential).where(RpcCredential.token_hash == token_hash)).first()
    if not credential:
        raise HTTPException(status_code=401, detail="Invalid RPC token")
    user = session.get(User, credential.user_id)
    if not user:
        raise HTTPException(status_code=401, detail="RPC user not found")
    if not user.activity_enabled:
        return {"success": True, "activity": None, "disabled": True}
    activity = (data.activity or "").strip()[:100]
    user.game_activity = activity or None
    user.activity_enabled = bool(activity)
    session.add(user)
    session.commit()
    memberships = session.exec(select(ServerMember.server_id).where(ServerMember.user_id == user.id)).all()
    recipients = set()
    if memberships:
        shared = session.exec(select(ServerMember.user_id).where(ServerMember.server_id.in_(memberships))).all()
        recipients.update(shared)
    relations = session.exec(select(Friend).where(
        Friend.status == FriendStatus.ACCEPTED,
        (Friend.user_id == user.id) | (Friend.friend_id == user.id)
    )).all()
    recipients.update(row.friend_id if row.user_id == user.id else row.user_id for row in relations)
    await hub.broadcast(recipients - {user.id}, {"event": "activity", "user_id": user.id, "activity": user.game_activity})
    return {"success": True, "activity": user.game_activity}


@app.patch("/me/activity")
async def update_activity(data: ActivityInput, user: User = Depends(current_user), session: Session = Depends(get_session)):
    user.activity_enabled = data.enabled
    user.game_activity = (data.activity or "").strip()[:100] if data.enabled and data.activity else None
    session.add(user)
    session.commit()
    memberships = session.exec(select(ServerMember.server_id).where(ServerMember.user_id == user.id)).all()
    recipients = set()
    if memberships:
        recipients.update(session.exec(select(ServerMember.user_id).where(ServerMember.server_id.in_(memberships))).all())
    await hub.broadcast(recipients - {user.id}, {"event": "activity", "user_id": user.id, "activity": user.game_activity})
    return {"enabled": user.activity_enabled, "activity": user.game_activity}


@app.post("/servers/{server_id}/channels")
def create_channel(server_id: int, data: ChannelInput, user: User = Depends(current_user), session: Session = Depends(get_session)):
    require_server_owner(session, server_id, user.id)
    count = len(session.exec(select(Channel).where(Channel.server_id == server_id)).all())
    channel = Channel(server_id=server_id, name=data.name.strip(), type=data.type, topic=data.topic, position=count)
    session.add(channel)
    session.commit()
    session.refresh(channel)
    return {"id": channel.id, "name": channel.name, "type": channel.type.value, "topic": channel.topic}


@app.patch("/channels/{channel_id}")
def update_channel(channel_id: int, data: ChannelUpdate, user: User = Depends(current_user), session: Session = Depends(get_session)):
    channel = require_channel(session, channel_id, user.id)
    require_server_owner(session, channel.server_id, user.id)
    for key, value in data.model_dump(exclude_unset=True).items():
        setattr(channel, key, value)
    session.add(channel)
    session.commit()
    session.refresh(channel)
    return {"id": channel.id, "name": channel.name, "topic": channel.topic, "type": channel.type.value}


@app.delete("/channels/{channel_id}")
def delete_channel(channel_id: int, user: User = Depends(current_user), session: Session = Depends(get_session)):
    channel = require_channel(session, channel_id, user.id)
    require_server_owner(session, channel.server_id, user.id)

    messages = session.exec(select(Message).where(Message.channel_id == channel_id)).all()
    message_ids = [message.id for message in messages]
    if message_ids:
        # Clear reply references before deleting the parent messages.
        replies = session.exec(select(Message).where(Message.reply_to_id.in_(message_ids))).all()
        for reply in replies:
            reply.reply_to_id = None
            session.add(reply)
        for attachment in session.exec(select(Attachment).where(Attachment.message_id.in_(message_ids))).all():
            session.delete(attachment)
        for reaction in session.exec(select(MessageReaction).where(MessageReaction.message_id.in_(message_ids))).all():
            session.delete(reaction)
        for message in messages:
            session.delete(message)

    session.delete(channel)
    session.commit()
    return {"success": True}


@app.get("/channels/{channel_id}/messages")
def get_channel_messages(channel_id: int, limit: int = 75, before_id: Optional[int] = None, user: User = Depends(current_user), session: Session = Depends(get_session)):
    channel = require_channel(session, channel_id, user.id)
    require_permission(session, channel, user.id, "view_channels")
    query = select(Message).where(Message.channel_id == channel_id)
    if before_id:
        query = query.where(Message.id < before_id)
    rows = session.exec(query.order_by(Message.id.desc()).limit(max(1, min(limit, 100)))).all()
    return [serialize_message(session, row, session.get(User, row.user_id), False, user.id) for row in reversed(rows)]


@app.post("/channels/{channel_id}/messages")
async def create_channel_message(channel_id: int, data: MessageInput, user: User = Depends(current_user), session: Session = Depends(get_session)):
    channel = require_channel(session, channel_id, user.id)
    require_permission(session, channel, user.id, "send_messages")
    if channel.type != ChannelType.TEXT:
        raise HTTPException(status_code=400, detail="Cannot post in a voice channel")
    if not data.content.strip() and not data.attachments:
        raise HTTPException(status_code=400, detail="Message is empty")
    if data.reply_to_id:
        parent = session.get(Message, data.reply_to_id)
        if not parent or parent.channel_id != channel_id:
            raise HTTPException(status_code=404, detail="Reply target not found")
    message = Message(channel_id=channel_id, user_id=user.id, content=data.content.strip(), reply_to_id=data.reply_to_id)
    session.add(message)
    session.commit()
    session.refresh(message)
    add_attachments(session, data.attachments, message_id=message.id)
    session.commit()
    payload = {"event": "new_message", "channel_id": channel_id, "message": serialize_message(session, message, user, False, user.id)}
    await broadcast_channel(session, channel, payload)
    return payload["message"]


@app.patch("/channels/{channel_id}/messages/{message_id}")
async def edit_channel_message(channel_id: int, message_id: int, data: MessageEdit, user: User = Depends(current_user), session: Session = Depends(get_session)):
    channel = require_channel(session, channel_id, user.id)
    message = session.get(Message, message_id)
    if not message or message.channel_id != channel_id:
        raise HTTPException(status_code=404, detail="Message not found")
    if message.user_id != user.id:
        raise HTTPException(status_code=403, detail="You can only edit your own messages")
    message.content = data.content.strip()
    message.edited_at = datetime.now(timezone.utc)
    session.add(message)
    session.commit()
    session.refresh(message)
    payload = {"event": "message_updated", "channel_id": channel_id, "message": serialize_message(session, message, session.get(User, message.user_id), False, user.id)}
    await broadcast_channel(session, channel, payload)
    return payload["message"]


@app.delete("/channels/{channel_id}/messages/{message_id}")
async def delete_channel_message(channel_id: int, message_id: int, user: User = Depends(current_user), session: Session = Depends(get_session)):
    channel = require_channel(session, channel_id, user.id)
    message = session.get(Message, message_id)
    if not message or message.channel_id != channel_id:
        raise HTTPException(status_code=404, detail="Message not found")
    is_owner = session.get(Server, channel.server_id).owner_id == user.id
    if message.user_id != user.id and not is_owner:
        raise HTTPException(status_code=403, detail="You cannot delete this message")
    for child in session.exec(select(Message).where(Message.reply_to_id == message_id)).all():
        child.reply_to_id = None
        session.add(child)
    for attachment in session.exec(select(Attachment).where(Attachment.message_id == message_id)).all():
        session.delete(attachment)
    for reaction in session.exec(select(MessageReaction).where(MessageReaction.message_id == message_id)).all():
        session.delete(reaction)
    session.delete(message)
    session.commit()
    await broadcast_channel(session, channel, {"event": "message_deleted", "channel_id": channel_id, "message_id": message_id})
    return {"success": True}


@app.post("/channels/{channel_id}/messages/{message_id}/reactions")
async def react_channel_message(channel_id: int, message_id: int, data: ReactionInput, user: User = Depends(current_user), session: Session = Depends(get_session)):
    channel = require_channel(session, channel_id, user.id)
    message = session.get(Message, message_id)
    if not message or message.channel_id != channel_id:
        raise HTTPException(status_code=404, detail="Message not found")
    existing = session.exec(select(MessageReaction).where(
        MessageReaction.message_id == message_id, MessageReaction.user_id == user.id, MessageReaction.emoji == data.emoji
    )).first()
    if existing:
        session.delete(existing)
    else:
        session.add(MessageReaction(message_id=message_id, user_id=user.id, emoji=data.emoji))
    session.commit()
    payload = {"event": "message_updated", "channel_id": channel_id, "message": serialize_message(session, message, session.get(User, message.user_id), False, user.id)}
    await broadcast_channel(session, channel, payload)
    return payload["message"]


@app.post("/channels/{channel_id}/messages/{message_id}/pin")
async def pin_channel_message(channel_id: int, message_id: int, user: User = Depends(current_user), session: Session = Depends(get_session)):
    channel = require_channel(session, channel_id, user.id)
    server = session.get(Server, channel.server_id)
    if message_id:
        message = session.get(Message, message_id)
        if not message or message.channel_id != channel_id:
            raise HTTPException(status_code=404, detail="Message not found")
        if message.user_id != user.id and server.owner_id != user.id:
            raise HTTPException(status_code=403, detail="Only the author or server owner can pin this")
        message.pinned = not message.pinned
        session.add(message)
        session.commit()
        session.refresh(message)
    payload = {"event": "message_updated", "channel_id": channel_id, "message": serialize_message(session, message, session.get(User, message.user_id), False, user.id)}
    await broadcast_channel(session, channel, payload)
    return payload["message"]


@app.get("/channels/{channel_id}/pins")
def get_pins(channel_id: int, user: User = Depends(current_user), session: Session = Depends(get_session)):
    require_channel(session, channel_id, user.id)
    rows = session.exec(select(Message).where(Message.channel_id == channel_id, Message.pinned == True).order_by(Message.id.desc()).limit(100)).all()
    return [serialize_message(session, row, session.get(User, row.user_id), False, user.id) for row in rows]


@app.get("/servers/{server_id}/search")
def search_messages(server_id: int, q: str, limit: int = 40, user: User = Depends(current_user), session: Session = Depends(get_session)):
    require_server_member(session, server_id, user.id)
    query = q.strip()
    if len(query) < 2:
        raise HTTPException(status_code=422, detail="Search needs at least 2 characters")
    channels = session.exec(select(Channel).where(Channel.server_id == server_id, Channel.type == ChannelType.TEXT)).all()
    channel_ids = [channel.id for channel in channels]
    if not channel_ids:
        return []
    rows = session.exec(select(Message).where(Message.channel_id.in_(channel_ids), func.lower(Message.content).contains(query.lower())).order_by(Message.id.desc()).limit(max(1, min(limit, 100)))).all()
    return [{"channel_id": row.channel_id, "channel_name": next((c.name for c in channels if c.id == row.channel_id), ""), "message": serialize_message(session, row, session.get(User, row.user_id), False, user.id)} for row in rows]


@app.post("/servers/{server_id}/invites")
def create_invite(server_id: int, data: InviteInput, user: User = Depends(current_user), session: Session = Depends(get_session)):
    require_server_member(session, server_id, user.id)
    code = secrets.token_urlsafe(7).replace("-", "").replace("_", "")[:10]
    expires = datetime.now(timezone.utc) + timedelta(hours=data.expires_hours) if data.expires_hours else None
    invite = ServerInvite(code=code, server_id=server_id, created_by=user.id, max_uses=data.max_uses, expires_at=expires)
    session.add(invite)
    session.commit()
    return {"code": code, "url": "/?invite=" + code, "expires_at": expires.isoformat() if expires else None, "max_uses": data.max_uses}


@app.post("/invites/{code}/join")
def join_invite(code: str, user: User = Depends(current_user), session: Session = Depends(get_session)):
    invite = session.exec(select(ServerInvite).where(ServerInvite.code == code)).first()
    if not invite:
        raise HTTPException(status_code=404, detail="Invite not found")
    expires_at = invite.expires_at
    if expires_at and expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at and expires_at < datetime.now(timezone.utc):
        raise HTTPException(status_code=410, detail="Invite expired")
    if invite.max_uses and invite.uses >= invite.max_uses:
        raise HTTPException(status_code=410, detail="Invite has reached its use limit")
    membership = session.exec(select(ServerMember).where(ServerMember.server_id == invite.server_id, ServerMember.user_id == user.id)).first()
    if not membership:
        session.add(ServerMember(server_id=invite.server_id, user_id=user.id))
        invite.uses += 1
        session.add(invite)
        session.commit()
    server = session.get(Server, invite.server_id)
    return {"success": True, "server_id": server.id, "server_name": server.name}


@app.websocket("/ws/{access_token}")
async def websocket_endpoint(websocket: WebSocket, access_token: str):
    with Session(engine) as session:
        try:
            payload = jwt.decode(access_token, JWT_SECRET, algorithms=[ALGORITHM])
            user_id = int(payload["sub"])
        except (JWTError, ValueError, KeyError):
            await websocket.close(code=1008)
            return
        user = session.get(User, user_id)
        if not user:
            await websocket.close(code=1008)
            return
        relations = session.exec(select(Friend).where(
            Friend.status == FriendStatus.ACCEPTED,
            (Friend.user_id == user_id) | (Friend.friend_id == user_id)
        )).all()
        friend_ids = {row.friend_id if row.user_id == user_id else row.user_id for row in relations}
        await hub.connect(websocket, user_id)
        user.status = UserStatus.ONLINE
        session.add(user)
        session.commit()

    await hub.broadcast(friend_ids, {"event": "presence", "user_id": user_id, "status": "online"})
    try:
        while True:
            data = await websocket.receive_json()
            if not isinstance(data, dict):
                continue
            event = data.get("event")
            with Session(engine) as session:
                if event == "set_status":
                    try:
                        status = UserStatus(data.get("status"))
                    except (ValueError, TypeError):
                        continue
                    user = session.get(User, user_id)
                    user.status = status
                    session.add(user)
                    session.commit()
                    await hub.broadcast(friend_ids, {"event": "presence", "user_id": user_id, "status": status.value})

                elif event == "typing":
                    try:
                        channel_id = int(data.get("channel_id", 0))
                        channel = require_channel(session, channel_id, user_id)
                        require_permission(session, channel, user_id, "send_messages")
                    except (ValueError, HTTPException):
                        continue
                    members = session.exec(select(ServerMember).where(ServerMember.server_id == channel.server_id)).all()
                    await hub.broadcast({m.user_id for m in members if m.user_id != user_id}, {
                        "event": "typing", "channel_id": channel_id, "user_id": user_id,
                        "username": session.get(User, user_id).username,
                    })

                elif event == "voice_join":
                    try:
                        channel_id = int(data.get("channel_id", 0))
                        channel = require_channel(session, channel_id, user_id)
                    except (ValueError, HTTPException):
                        continue
                    if channel.type != ChannelType.VOICE or not has_server_permission(session, channel.server_id, user_id, "connect_voice", channel.id):
                        continue
                    room = hub.voice_rooms.setdefault(channel_id, {})
                    previous = [member_id for member_id in room if member_id != user_id]
                    room[user_id] = websocket
                    await websocket.send_json({"event": "voice_state", "channel_id": channel_id, "members": previous})
                    for member_id, peer_socket in list(room.items()):
                        if member_id != user_id:
                            await peer_socket.send_json({"event": "voice_user_joined", "channel_id": channel_id, "user_id": user_id})

                elif event == "voice_leave":
                    try:
                        channel_id = int(data.get("channel_id", 0))
                    except (ValueError, TypeError):
                        continue
                    room = hub.voice_rooms.get(channel_id, {})
                    if room.get(user_id) is websocket:
                        room.pop(user_id, None)
                        for peer_socket in list(room.values()):
                            await peer_socket.send_json({"event": "voice_user_left", "channel_id": channel_id, "user_id": user_id})
                        if not room:
                            hub.voice_rooms.pop(channel_id, None)

                elif event == "dm_call_join":
                    try:
                        dm_id = int(data.get("dm_id", 0))
                        dm = require_dm(session, dm_id, user_id)
                    except (ValueError, HTTPException):
                        continue
                    room = hub.dm_call_rooms.setdefault(dm_id, {})
                    if len(room) >= 2 and user_id not in room:
                        await websocket.send_json({"event":"dm_call_error","message":"Собеседник уже участвует в звонке"})
                        continue
                    other_ids = [member_id for member_id in room if member_id != user_id]
                    room[user_id] = websocket
                    await websocket.send_json({"event":"dm_call_state","dm_id":dm_id,"members":other_ids})
                    other_user_id = dm.user2_id if dm.user1_id == user_id else dm.user1_id
                    if other_user_id not in room:
                        await hub.send_user(other_user_id, {"event":"dm_call_incoming","dm_id":dm_id,"from_user":user_id})
                    for peer in list(room.values()):
                        if peer is not websocket:
                            await peer.send_json({"event":"dm_call_user_joined","dm_id":dm_id,"user_id":user_id})

                elif event == "dm_call_reject":
                    try:
                        dm_id = int(data.get("dm_id", 0))
                        dm = require_dm(session, dm_id, user_id)
                    except (ValueError, HTTPException):
                        continue
                    other_user_id = dm.user2_id if dm.user1_id == user_id else dm.user1_id
                    await hub.send_user(other_user_id, {"event":"dm_call_rejected","dm_id":dm_id,"user_id":user_id})

                elif event == "dm_call_leave":
                    try:
                        dm_id = int(data.get("dm_id", 0))
                    except (ValueError, TypeError):
                        continue
                    room = hub.dm_call_rooms.get(dm_id, {})
                    if room.get(user_id) is websocket:
                        room.pop(user_id, None)
                        for peer in list(room.values()):
                            await peer.send_json({"event":"dm_call_user_left","dm_id":dm_id,"user_id":user_id})
                        if not room:
                            hub.dm_call_rooms.pop(dm_id, None)

                elif event == "dm_webrtc_signal":
                    try:
                        dm_id = int(data.get("dm_id", 0))
                        target_id = int(data.get("target_id", 0))
                        require_dm(session, dm_id, user_id)
                    except (ValueError, HTTPException):
                        continue
                    signal = data.get("signal")
                    room = hub.dm_call_rooms.get(dm_id, {})
                    if room.get(user_id) is not websocket or target_id not in room:
                        continue
                    if not isinstance(signal, dict) or signal.get("type") not in ("offer", "answer", "ice-candidate"):
                        continue
                    await room[target_id].send_json({"event":"dm_webrtc_signal","dm_id":dm_id,"from_user":user_id,"signal":signal})

                elif event == "webrtc_signal":
                    try:
                        channel_id = int(data.get("channel_id", 0))
                        target_id = int(data.get("target_id", 0))
                    except (ValueError, TypeError):
                        continue
                    signal = data.get("signal")
                    room = hub.voice_rooms.get(channel_id, {})
                    if room.get(user_id) is not websocket or target_id not in room:
                        continue
                    if not isinstance(signal, dict) or signal.get("type") not in ("offer", "answer", "ice-candidate"):
                        continue
                    await room[target_id].send_json({"event": "webrtc_signal", "channel_id": channel_id, "from_user": user_id, "signal": signal})

    except WebSocketDisconnect:
        logger.info("WebSocket disconnected for user %s", user_id)
    except Exception as exc:
        logger.exception("WebSocket failure for user %s: %s", user_id, type(exc).__name__)
        try:
            await websocket.close(code=1011)
        except RuntimeError:
            logger.debug("WebSocket was already closed")
    finally:
        hub.disconnect(websocket)
        with Session(engine) as session:
            user = session.get(User, user_id)
            if user and not hub.user_sockets.get(user_id):
                user.status = UserStatus.OFFLINE
                session.add(user)
                session.commit()
                relations = session.exec(select(Friend).where(
                    Friend.status == FriendStatus.ACCEPTED,
                    (Friend.user_id == user_id) | (Friend.friend_id == user_id)
                )).all()
                ids = {row.friend_id if row.user_id == user_id else row.user_id for row in relations}
                await hub.broadcast(ids, {"event": "presence", "user_id": user_id, "status": "offline"})


@app.get("/health")
def health():
    return {"status": "ok", "application": "BazCord", "version": "3.0.0"}


@app.get("/")
def index():
    return FileResponse("frontend/index.html")
