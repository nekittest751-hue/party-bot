import hashlib
import hmac
import logging
import os
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from jose import JWTError, jwt
from pydantic import BaseModel, Field
from sqlalchemy import inspect, text
from sqlmodel import Session, SQLModel, create_engine, select

from models import (
    Channel, ChannelType, DM, DMMessage, Friend, FriendStatus,
    Message, Role, Server, ServerMember, User, UserStatus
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
PROFILE_FONTS = {"sans", "rounded", "serif", "mono", "display"}
PROFILE_DECORATIONS = {"none", "sparkle", "crown", "orbit", "flower"}
PROFILE_EFFECTS = {"none", "glow", "gradient", "aurora"}


def migrate_profile_columns():
    additions = {
        "display_name": "VARCHAR(48)",
        "banner_url": "VARCHAR(600)",
        "pronouns": "VARCHAR(40)",
        "name_font": "VARCHAR(24) DEFAULT 'sans' NOT NULL",
        "decoration": "VARCHAR(24) DEFAULT 'none' NOT NULL",
        "profile_effect": "VARCHAR(24) DEFAULT 'none' NOT NULL",
        "accent_color": "VARCHAR(7) DEFAULT '#5865f2' NOT NULL",
    }
    with engine.begin() as connection:
        columns = {column["name"] for column in inspect(connection).get_columns("users")}
        for column_name, declaration in additions.items():
            if column_name not in columns:
                connection.execute(text(
                    "ALTER TABLE users ADD COLUMN " + column_name + " " + declaration
                ))


@asynccontextmanager
async def lifespan(app: FastAPI):
    SQLModel.metadata.create_all(engine)
    migrate_profile_columns()
    yield


app = FastAPI(title="BazCord API", version="2.0.0", lifespan=lifespan)
cors_origins = [origin.strip() for origin in os.getenv("CORS_ORIGINS", "*").split(",") if origin.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins or ["*"],
    allow_credentials=cors_origins != ["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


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
        "id": user.id,
        "username": user.username,
        "tag": user.tag,
        "display_name": user.display_name,
        "avatar_url": user.avatar_url,
        "banner_url": user.banner_url,
        "pronouns": user.pronouns,
        "bio": user.bio,
        "name_font": user.name_font or "sans",
        "decoration": user.decoration or "none",
        "profile_effect": user.profile_effect or "none",
        "accent_color": user.accent_color or "#5865f2",
        "status": user.status.value if isinstance(user.status, UserStatus) else str(user.status),
    }


def public_message(message, author: User) -> dict:
    return {
        "id": message.id,
        "content": message.content,
        "user": public_user(author),
        "created_at": message.created_at.isoformat(),
    }


def require_server_member(session: Session, server_id: int, user_id: int):
    membership = session.exec(
        select(ServerMember).where(
            ServerMember.server_id == server_id,
            ServerMember.user_id == user_id,
        )
    ).first()
    if not membership:
        raise HTTPException(status_code=403, detail="Not a server member")
    return membership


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
    if len(value) > 600 or not value.startswith(("https://", "http://")):
        raise HTTPException(status_code=422, detail=field_name + " must be an http(s) URL under 600 characters")
    return value


class RegisterInput(BaseModel):
    username: str = Field(min_length=3, max_length=32, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=8, max_length=128)


class LoginInput(BaseModel):
    username: str
    password: str


class ServerInput(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    icon_url: Optional[str] = None


class ChannelInput(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    type: ChannelType = ChannelType.TEXT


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


@app.post("/register")
def register(data: RegisterInput, session: Session = Depends(get_session)):
    username = data.username.strip()
    if session.exec(select(User).where(User.username == username)).first():
        raise HTTPException(status_code=409, detail="Username already exists")
    user = User(
        username=username,
        tag=f"{secrets.randbelow(10000):04d}",
        password_hash=hash_password(data.password),
    )
    session.add(user)
    session.commit()
    session.refresh(user)
    return {
        "access_token": create_token(user.id),
        "token_type": "bearer",
        "user": public_user(user),
    }


@app.post("/login")
def login(data: LoginInput, session: Session = Depends(get_session)):
    user = session.exec(select(User).where(User.username == data.username)).first()
    if not user or not verify_password(data.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Incorrect username or password")
    return {
        "access_token": create_token(user.id),
        "token_type": "bearer",
        "user": public_user(user),
    }


@app.get("/me")
def get_me(user: User = Depends(current_user)):
    return public_user(user)


@app.patch("/me")
def update_me(
    data: ProfileInput,
    user: User = Depends(current_user),
    session: Session = Depends(get_session),
):
    changes = data.model_dump(exclude_unset=True)
    new_username = changes.get("username")
    if new_username:
        new_username = new_username.strip()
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


@app.get("/users/{username}")
def get_public_profile(username: str, session: Session = Depends(get_session)):
    user = session.exec(select(User).where(User.username == username)).first()
    if not user:
        raise HTTPException(status_code=404, detail="Profile not found")
    return public_user(user)


@app.get("/friends")
def get_friends(user: User = Depends(current_user), session: Session = Depends(get_session)):
    rows = session.exec(
        select(Friend).where((Friend.user_id == user.id) | (Friend.friend_id == user.id))
    ).all()
    result = []
    for row in rows:
        other_id = row.friend_id if row.user_id == user.id else row.user_id
        other = session.get(User, other_id)
        if other:
            result.append({
                "request_id": row.id,
                "status": row.status.value,
                "direction": "outgoing" if row.user_id == user.id else "incoming",
                "user": public_user(other),
            })
    return result


@app.post("/friends/request")
def request_friend(
    data: FriendInput,
    user: User = Depends(current_user),
    session: Session = Depends(get_session),
):
    target = session.exec(select(User).where(User.username == data.username)).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    if target.id == user.id:
        raise HTTPException(status_code=400, detail="You cannot add yourself")

    existing = session.exec(
        select(Friend).where(
            ((Friend.user_id == user.id) & (Friend.friend_id == target.id))
            | ((Friend.user_id == target.id) & (Friend.friend_id == user.id))
        )
    ).first()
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
def accept_friend(
    data: AcceptFriendInput,
    user: User = Depends(current_user),
    session: Session = Depends(get_session),
):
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
def delete_friend(
    request_id: int,
    user: User = Depends(current_user),
    session: Session = Depends(get_session),
):
    relation = session.get(Friend, request_id)
    if not relation:
        raise HTTPException(status_code=404, detail="Relationship not found")
    if user.id not in (relation.user_id, relation.friend_id):
        raise HTTPException(status_code=403, detail="Forbidden")
    session.delete(relation)
    session.commit()
    return {"success": True}


@app.post("/dm/{friend_id}")
def create_dm(
    friend_id: int,
    user: User = Depends(current_user),
    session: Session = Depends(get_session),
):
    relation = session.exec(
        select(Friend).where(
            Friend.status == FriendStatus.ACCEPTED,
            ((Friend.user_id == user.id) & (Friend.friend_id == friend_id))
            | ((Friend.user_id == friend_id) & (Friend.friend_id == user.id)),
        )
    ).first()
    if not relation:
        raise HTTPException(status_code=403, detail="You must be friends first")
    first_id, second_id = sorted((user.id, friend_id))
    dm = session.exec(
        select(DM).where(DM.user1_id == first_id, DM.user2_id == second_id)
    ).first()
    if not dm:
        dm = DM(user1_id=first_id, user2_id=second_id)
        session.add(dm)
        session.commit()
        session.refresh(dm)
    return {"id": dm.id}


@app.get("/dm/{dm_id}/messages")
def get_dm_messages(
    dm_id: int,
    limit: int = 50,
    user: User = Depends(current_user),
    session: Session = Depends(get_session),
):
    require_dm(session, dm_id, user.id)
    rows = session.exec(
        select(DMMessage)
        .where(DMMessage.dm_id == dm_id)
        .order_by(DMMessage.id.desc())
        .limit(max(1, min(limit, 100)))
    ).all()
    return [public_message(message, session.get(User, message.user_id)) for message in reversed(rows)]


@app.get("/servers")
def get_servers(user: User = Depends(current_user), session: Session = Depends(get_session)):
    memberships = session.exec(
        select(ServerMember).where(ServerMember.user_id == user.id)
    ).all()
    result = []
    for membership in memberships:
        server = session.get(Server, membership.server_id)
        if server:
            result.append({
                "id": server.id,
                "name": server.name,
                "icon_url": server.icon_url,
                "owner_id": server.owner_id,
            })
    return result


@app.post("/servers")
def create_server(
    data: ServerInput,
    user: User = Depends(current_user),
    session: Session = Depends(get_session),
):
    server = Server(name=data.name.strip(), owner_id=user.id, icon_url=validate_image_url(data.icon_url, "icon_url"))
    session.add(server)
    session.commit()
    session.refresh(server)

    session.add(ServerMember(server_id=server.id, user_id=user.id))
    session.add(Role(
        server_id=server.id,
        name="@everyone",
        permissions={"view_channels": True, "send_messages": True, "connect_voice": True},
    ))
    session.add(Channel(server_id=server.id, name="general", type=ChannelType.TEXT, position=0))
    session.add(Channel(server_id=server.id, name="rules", type=ChannelType.TEXT, position=1))
    session.add(Channel(server_id=server.id, name="General", type=ChannelType.VOICE, position=2))
    session.commit()
    return {"id": server.id, "name": server.name, "icon_url": server.icon_url}


@app.get("/servers/{server_id}")
def get_server(
    server_id: int,
    user: User = Depends(current_user),
    session: Session = Depends(get_session),
):
    require_server_member(session, server_id, user.id)
    server = session.get(Server, server_id)
    channels = session.exec(
        select(Channel).where(Channel.server_id == server_id).order_by(Channel.position)
    ).all()
    memberships = session.exec(
        select(ServerMember).where(ServerMember.server_id == server_id)
    ).all()
    members = []
    for membership in memberships:
        member_user = session.get(User, membership.user_id)
        if member_user:
            members.append(public_user(member_user))
    return {
        "id": server.id,
        "name": server.name,
        "icon_url": server.icon_url,
        "owner_id": server.owner_id,
        "channels": [
            {"id": channel.id, "name": channel.name, "type": channel.type.value, "position": channel.position}
            for channel in channels
        ],
        "members": members,
    }


@app.post("/servers/{server_id}/channels")
def create_channel(
    server_id: int,
    data: ChannelInput,
    user: User = Depends(current_user),
    session: Session = Depends(get_session),
):
    server = session.get(Server, server_id)
    if not server:
        raise HTTPException(status_code=404, detail="Server not found")
    require_server_member(session, server_id, user.id)
    if server.owner_id != user.id:
        raise HTTPException(status_code=403, detail="Only the server owner can create channels")
    count = len(session.exec(select(Channel).where(Channel.server_id == server_id)).all())
    channel = Channel(
        server_id=server_id,
        name=data.name.strip(),
        type=data.type,
        position=count,
    )
    session.add(channel)
    session.commit()
    session.refresh(channel)
    return {"id": channel.id, "name": channel.name, "type": channel.type.value}


@app.get("/channels/{channel_id}/messages")
def get_channel_messages(
    channel_id: int,
    limit: int = 50,
    user: User = Depends(current_user),
    session: Session = Depends(get_session),
):
    require_channel(session, channel_id, user.id)
    rows = session.exec(
        select(Message)
        .where(Message.channel_id == channel_id)
        .order_by(Message.id.desc())
        .limit(max(1, min(limit, 100)))
    ).all()
    return [public_message(message, session.get(User, message.user_id)) for message in reversed(rows)]


class ConnectionHub:
    def __init__(self):
        self.user_sockets = {}
        self.socket_users = {}
        self.voice_rooms = {}

    async def connect(self, websocket: WebSocket, user_id: int):
        await websocket.accept()
        self.user_sockets.setdefault(user_id, set()).add(websocket)
        self.socket_users[websocket] = user_id

    def disconnect(self, websocket: WebSocket):
        user_id = self.socket_users.pop(websocket, None)
        if user_id is None:
            return None
        sockets = self.user_sockets.get(user_id, set())
        sockets.discard(websocket)
        if not sockets:
            self.user_sockets.pop(user_id, None)
        for channel_id, room in list(self.voice_rooms.items()):
            if room.get(user_id) is websocket:
                room.pop(user_id, None)
                if not room:
                    self.voice_rooms.pop(channel_id, None)
        return user_id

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


hub = ConnectionHub()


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

        relations = session.exec(
            select(Friend).where(
                Friend.status == FriendStatus.ACCEPTED,
                (Friend.user_id == user_id) | (Friend.friend_id == user_id),
            )
        ).all()
        friend_ids = {
            relation.friend_id if relation.user_id == user_id else relation.user_id
            for relation in relations
        }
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
                if event == "channel_message":
                    try:
                        channel_id = int(data.get("channel_id", 0))
                        content = str(data.get("content", "")).strip()
                        if not content or len(content) > 4000:
                            continue
                        channel = require_channel(session, channel_id, user_id)
                        if channel.type != ChannelType.TEXT:
                            continue
                    except (ValueError, HTTPException):
                        continue

                    message = Message(channel_id=channel_id, user_id=user_id, content=content)
                    session.add(message)
                    session.commit()
                    session.refresh(message)
                    memberships = session.exec(
                        select(ServerMember).where(ServerMember.server_id == channel.server_id)
                    ).all()
                    await hub.broadcast(
                        {membership.user_id for membership in memberships},
                        {
                            "event": "new_message",
                            "channel_id": channel_id,
                            "message": public_message(message, session.get(User, user_id)),
                        },
                    )

                elif event == "dm_message":
                    try:
                        dm_id = int(data.get("dm_id", 0))
                        content = str(data.get("content", "")).strip()
                        if not content or len(content) > 4000:
                            continue
                        dm = require_dm(session, dm_id, user_id)
                    except (ValueError, HTTPException):
                        continue

                    message = DMMessage(dm_id=dm_id, user_id=user_id, content=content)
                    session.add(message)
                    session.commit()
                    session.refresh(message)
                    await hub.broadcast(
                        {dm.user1_id, dm.user2_id},
                        {
                            "event": "new_dm_message",
                            "dm_id": dm_id,
                            "message": public_message(message, session.get(User, user_id)),
                        },
                    )

                elif event == "set_status":
                    try:
                        status = UserStatus(data.get("status"))
                    except (ValueError, TypeError):
                        continue
                    current = session.get(User, user_id)
                    current.status = status
                    session.add(current)
                    session.commit()
                    await hub.broadcast(
                        friend_ids,
                        {"event": "presence", "user_id": user_id, "status": status.value},
                    )

                elif event in ("voice_join", "voice_leave"):
                    try:
                        channel_id = int(data.get("channel_id", 0))
                    except (ValueError, TypeError):
                        continue

                    if event == "voice_join":
                        try:
                            channel = require_channel(session, channel_id, user_id)
                            if channel.type != ChannelType.VOICE:
                                continue
                        except HTTPException:
                            continue

                        room = hub.voice_rooms.setdefault(channel_id, {})
                        existing_members = [member_id for member_id in room if member_id != user_id]
                        room[user_id] = websocket
                        await websocket.send_json({
                            "event": "voice_state",
                            "channel_id": channel_id,
                            "members": existing_members,
                        })
                        for member_id, peer_socket in list(room.items()):
                            if member_id != user_id:
                                await peer_socket.send_json({
                                    "event": "voice_user_joined",
                                    "channel_id": channel_id,
                                    "user_id": user_id,
                                })
                    else:
                        room = hub.voice_rooms.get(channel_id, {})
                        if room.get(user_id) is websocket:
                            room.pop(user_id, None)
                            for peer_socket in list(room.values()):
                                await peer_socket.send_json({
                                    "event": "voice_user_left",
                                    "channel_id": channel_id,
                                    "user_id": user_id,
                                })
                            if not room:
                                hub.voice_rooms.pop(channel_id, None)

                elif event == "webrtc_signal":
                    try:
                        channel_id = int(data.get("channel_id", 0))
                        target_id = int(data.get("target_id", 0))
                    except (ValueError, TypeError):
                        continue
                    signal = data.get("signal")
                    room = hub.voice_rooms.get(channel_id, {})
                    if (
                        room.get(user_id) is not websocket
                        or target_id not in room
                        or not isinstance(signal, dict)
                        or signal.get("type") not in ("offer", "answer", "ice-candidate")
                    ):
                        continue
                    await room[target_id].send_json({
                        "event": "webrtc_signal",
                        "channel_id": channel_id,
                        "from_user": user_id,
                        "signal": signal,
                    })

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
                relations = session.exec(
                    select(Friend).where(
                        Friend.status == FriendStatus.ACCEPTED,
                        (Friend.user_id == user_id) | (Friend.friend_id == user_id),
                    )
                ).all()
                offline_friend_ids = {
                    relation.friend_id if relation.user_id == user_id else relation.user_id
                    for relation in relations
                }
                await hub.broadcast(
                    offline_friend_ids,
                    {"event": "presence", "user_id": user_id, "status": "offline"},
                )


@app.get("/health")
def health():
    return {"status": "ok", "application": "BazCord", "version": "2.0.0"}


@app.get("/")
def index():
    return FileResponse("frontend/index.html")


app.mount("/static", StaticFiles(directory="frontend"), name="static")
