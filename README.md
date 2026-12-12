# BazCord

Discord-inspired chat application using FastAPI, SQLModel, SQLite/PostgreSQL and vanilla HTML/CSS/JavaScript.

## Local run

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export JWT_SECRET="replace-with-a-long-random-secret"
uvicorn main:app --reload
```

Open http://localhost:8000.

## Render

The repository includes render.yaml. Create a Blueprint in Render and apply it.

SQLite on Render's free filesystem is ephemeral; data can be lost on redeploy/restart. Use managed PostgreSQL for persistent production data and set DATABASE_URL to its connection string.

WebRTC signaling is implemented over WebSocket. Configure TURN servers for reliable voice connectivity. File upload UI is not connected to a storage API yet.
