# BazCord

BazCord is a Discord-inspired community chat app with its own UI, profile system and server spaces.

## Features

- Account registration and JWT authentication
- Servers, text channels and voice channels
- Direct messages and friend requests
- Real-time chat, typing events and online presence
- Message replies, editing, deletion, pins and emoji reactions
- Server message search and invitation links with expiry/use limits
- Profile editor: avatar, banner, display name, @username, pronouns, bio, nickname fonts, decorations and profile effects
- Uploads for avatars, banners and chat attachments
- Browser WebRTC voice with microphone mute
- Dark/light theme and responsive mobile layout

## Local development

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export JWT_SECRET="replace-this-with-a-long-random-secret"
uvicorn main:app --reload
```

Open http://localhost:8000.

## Environment

- `JWT_SECRET`: required signing secret.
- `DATABASE_URL`: SQLite by default; set a PostgreSQL connection URL for persistent production data.
- `UPLOAD_DIR`: optional upload directory; defaults to `uploads/`.

## Render notes

The Render deployment uses a free web service. Its local filesystem is ephemeral, so SQLite data and uploaded files are not guaranteed to survive instance replacement or redeploy. For persistent use, attach a persistent disk for uploads and use managed PostgreSQL for application data.

WebRTC voice currently uses STUN for peer discovery. For reliable connections across restrictive networks, configure a TURN service. File types are allow-listed and uploads are limited to 12 MB.
