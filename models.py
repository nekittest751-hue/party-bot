from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from sqlalchemy import Column, Index, JSON, String, UniqueConstraint
from sqlmodel import Field, SQLModel


def utc_now():
    return datetime.now(timezone.utc)


class UserStatus(str, Enum):
    ONLINE = "online"
    IDLE = "idle"
    DND = "dnd"
    OFFLINE = "offline"


class ChannelType(str, Enum):
    TEXT = "text"
    VOICE = "voice"


class FriendStatus(str, Enum):
    PENDING = "pending"
    ACCEPTED = "accepted"


class User(SQLModel, table=True):
    __tablename__ = "users"
    id: Optional[int] = Field(default=None, primary_key=True)
    username: str = Field(sa_column=Column(String(32), unique=True, index=True, nullable=False))
    tag: str = Field(default="0000", max_length=4)
    password_hash: str
    display_name: Optional[str] = Field(default=None, max_length=48)
    avatar_url: Optional[str] = Field(default=None, max_length=600)
    banner_url: Optional[str] = Field(default=None, max_length=600)
    pronouns: Optional[str] = Field(default=None, max_length=40)
    bio: Optional[str] = Field(default=None, max_length=500)
    name_font: str = Field(default="sans", max_length=24)
    decoration: str = Field(default="none", max_length=24)
    profile_effect: str = Field(default="none", max_length=24)
    accent_color: str = Field(default="#5865f2", max_length=7)
    game_activity: Optional[str] = Field(default=None, max_length=100)
    activity_enabled: bool = Field(default=False)
    status: UserStatus = Field(default=UserStatus.OFFLINE)
    created_at: datetime = Field(default_factory=utc_now)


class Server(SQLModel, table=True):
    __tablename__ = "servers"
    id: Optional[int] = Field(default=None, primary_key=True)
    name: str = Field(max_length=100)
    owner_id: int = Field(foreign_key="users.id", index=True)
    icon_url: Optional[str] = Field(default=None, max_length=600)
    description: Optional[str] = Field(default=None, max_length=500)
    community_enabled: bool = Field(default=False)
    community_tag: Optional[str] = Field(default=None, max_length=24, sa_column_kwargs={"unique": True, "index": True})
    created_at: datetime = Field(default_factory=utc_now)


class ServerMember(SQLModel, table=True):
    __tablename__ = "server_members"
    __table_args__ = (UniqueConstraint("server_id", "user_id"),)
    id: Optional[int] = Field(default=None, primary_key=True)
    server_id: int = Field(foreign_key="servers.id", index=True)
    user_id: int = Field(foreign_key="users.id", index=True)
    joined_at: datetime = Field(default_factory=utc_now)


class Channel(SQLModel, table=True):
    __tablename__ = "channels"
    id: Optional[int] = Field(default=None, primary_key=True)
    server_id: int = Field(foreign_key="servers.id", index=True)
    name: str = Field(max_length=100)
    type: ChannelType = Field(default=ChannelType.TEXT)
    topic: Optional[str] = Field(default=None, max_length=300)
    position: int = Field(default=0)
    created_at: datetime = Field(default_factory=utc_now)


class Role(SQLModel, table=True):
    __tablename__ = "roles"
    id: Optional[int] = Field(default=None, primary_key=True)
    server_id: int = Field(foreign_key="servers.id", index=True)
    name: str = Field(max_length=50)
    color: str = Field(default="#99aab5", max_length=7)
    permissions: dict = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    position: int = Field(default=0)


class ChannelPermission(SQLModel, table=True):
    __tablename__ = "channel_permissions"
    __table_args__ = (UniqueConstraint("channel_id", "role_id"),)
    id: Optional[int] = Field(default=None, primary_key=True)
    channel_id: int = Field(foreign_key="channels.id", index=True)
    role_id: int = Field(foreign_key="roles.id", index=True)
    allow: dict = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    deny: dict = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))


class ServerWebhook(SQLModel, table=True):
    __tablename__ = "server_webhooks"
    id: Optional[int] = Field(default=None, primary_key=True)
    server_id: int = Field(foreign_key="servers.id", index=True)
    channel_id: int = Field(foreign_key="channels.id", index=True)
    name: str = Field(max_length=80)
    token_hash: str = Field(max_length=128)
    created_by: int = Field(foreign_key="users.id", index=True)
    created_at: datetime = Field(default_factory=utc_now)


class RpcCredential(SQLModel, table=True):
    __tablename__ = "rpc_credentials"
    id: Optional[int] = Field(default=None, primary_key=True)
    user_id: int = Field(foreign_key="users.id", index=True)
    token_hash: str = Field(max_length=64, unique=True, index=True)
    created_at: datetime = Field(default_factory=utc_now)


class ServerAsset(SQLModel, table=True):
    __tablename__ = "server_assets"
    id: Optional[int] = Field(default=None, primary_key=True)
    server_id: int = Field(foreign_key="servers.id", index=True)
    name: str = Field(max_length=32)
    asset_type: str = Field(max_length=12)
    url: str = Field(max_length=600)
    created_by: int = Field(foreign_key="users.id", index=True)
    created_at: datetime = Field(default_factory=utc_now)


class UserRole(SQLModel, table=True):
    __tablename__ = "user_roles"
    __table_args__ = (UniqueConstraint("user_id", "role_id"),)
    id: Optional[int] = Field(default=None, primary_key=True)
    user_id: int = Field(foreign_key="users.id", index=True)
    role_id: int = Field(foreign_key="roles.id", index=True)


class Message(SQLModel, table=True):
    __tablename__ = "messages"
    __table_args__ = (Index("ix_messages_channel_created", "channel_id", "created_at"),)
    id: Optional[int] = Field(default=None, primary_key=True)
    channel_id: int = Field(foreign_key="channels.id", index=True)
    user_id: int = Field(foreign_key="users.id", index=True)
    content: str = Field(default="", max_length=4000)
    reply_to_id: Optional[int] = Field(default=None, foreign_key="messages.id")
    pinned: bool = Field(default=False)
    edited_at: Optional[datetime] = None
    created_at: datetime = Field(default_factory=utc_now)


class MessageReaction(SQLModel, table=True):
    __tablename__ = "message_reactions"
    __table_args__ = (UniqueConstraint("message_id", "user_id", "emoji"),)
    id: Optional[int] = Field(default=None, primary_key=True)
    message_id: int = Field(foreign_key="messages.id", index=True)
    user_id: int = Field(foreign_key="users.id", index=True)
    emoji: str = Field(max_length=32)


class Friend(SQLModel, table=True):
    __tablename__ = "friends"
    __table_args__ = (UniqueConstraint("user_id", "friend_id"),)
    id: Optional[int] = Field(default=None, primary_key=True)
    user_id: int = Field(foreign_key="users.id", index=True)
    friend_id: int = Field(foreign_key="users.id", index=True)
    status: FriendStatus = Field(default=FriendStatus.PENDING)
    created_at: datetime = Field(default_factory=utc_now)


class DM(SQLModel, table=True):
    __tablename__ = "direct_messages"
    __table_args__ = (UniqueConstraint("user1_id", "user2_id"),)
    id: Optional[int] = Field(default=None, primary_key=True)
    user1_id: int = Field(foreign_key="users.id", index=True)
    user2_id: int = Field(foreign_key="users.id", index=True)
    created_at: datetime = Field(default_factory=utc_now)


class DMMessage(SQLModel, table=True):
    __tablename__ = "dm_messages"
    __table_args__ = (Index("ix_dm_messages_dm_created", "dm_id", "created_at"),)
    id: Optional[int] = Field(default=None, primary_key=True)
    dm_id: int = Field(foreign_key="direct_messages.id", index=True)
    user_id: int = Field(foreign_key="users.id", index=True)
    content: str = Field(default="", max_length=4000)
    reply_to_id: Optional[int] = Field(default=None, foreign_key="dm_messages.id")
    edited_at: Optional[datetime] = None
    created_at: datetime = Field(default_factory=utc_now)


class DMReaction(SQLModel, table=True):
    __tablename__ = "dm_reactions"
    __table_args__ = (UniqueConstraint("dm_message_id", "user_id", "emoji"),)
    id: Optional[int] = Field(default=None, primary_key=True)
    dm_message_id: int = Field(foreign_key="dm_messages.id", index=True)
    user_id: int = Field(foreign_key="users.id", index=True)
    emoji: str = Field(max_length=32)


class Attachment(SQLModel, table=True):
    __tablename__ = "attachments"
    id: Optional[int] = Field(default=None, primary_key=True)
    message_id: Optional[int] = Field(default=None, foreign_key="messages.id", index=True)
    dm_message_id: Optional[int] = Field(default=None, foreign_key="dm_messages.id", index=True)
    filename: str = Field(max_length=255)
    file_url: str = Field(max_length=1000)
    content_type: Optional[str] = None
    size: int = Field(default=0)
    created_at: datetime = Field(default_factory=utc_now)


class ServerInvite(SQLModel, table=True):
    __tablename__ = "server_invites"
    id: Optional[int] = Field(default=None, primary_key=True)
    code: str = Field(sa_column=Column(String(16), unique=True, index=True, nullable=False))
    server_id: int = Field(foreign_key="servers.id", index=True)
    created_by: int = Field(foreign_key="users.id", index=True)
    uses: int = Field(default=0)
    max_uses: Optional[int] = None
    expires_at: Optional[datetime] = None
    created_at: datetime = Field(default_factory=utc_now)
