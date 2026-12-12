import os, secrets, hashlib, hmac, logging
from datetime import datetime, timedelta, timezone
from typing import Optional
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException, Depends, Header, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from jose import jwt, JWTError
from sqlmodel import SQLModel, Session, create_engine, select
from models import User, Server, ServerMember, Channel, Role, Message, Friend, DM, DMMessage, UserStatus, ChannelType, FriendStatus

logging.basicConfig(level=logging.INFO)
log=logging.getLogger("bazcord")
DB=os.getenv("DATABASE_URL","sqlite:///./bazcord.db")
if DB.startswith("postgres://"): DB=DB.replace("postgres://","postgresql://",1)
engine=create_engine(DB,connect_args={"check_same_thread":False} if DB.startswith("sqlite") else {},pool_pre_ping=True)
SECRET=os.getenv("JWT_SECRET")
if not SECRET: raise RuntimeError("JWT_SECRET is required")

@asynccontextmanager
async def lifespan(app):
    SQLModel.metadata.create_all(engine)
    yield
app=FastAPI(title="BazCord API",version="1.0.0",lifespan=lifespan)
origins=os.getenv("CORS_ORIGINS","*").split(",")
app.add_middleware(CORSMiddleware,allow_origins=origins,allow_credentials=origins!=["*"],allow_methods=["*"],allow_headers=["*"])

def db():
    with Session(engine) as s: yield s
def hash_pw(p):
    salt=secrets.token_hex(16)
    digest=hashlib.pbkdf2_hmac("sha256",p.encode(),salt.encode(),310000).hex()
    return salt+"$"+digest
def verify_pw(p,stored):
    try:
        salt,expected=stored.split("$",1)
        actual=hashlib.pbkdf2_hmac("sha256",p.encode(),salt.encode(),310000).hex()
        return hmac.compare_digest(actual,expected)
    except ValueError: return False
def token(uid):
    now=datetime.now(timezone.utc)
    return jwt.encode({"sub":str(uid),"iat":now,"exp":now+timedelta(days=7)},SECRET,algorithm="HS256")
def user_from_token(t,s):
    try: uid=int(jwt.decode(t,SECRET,algorithms=["HS256"])["sub"])
    except (JWTError,ValueError,KeyError): raise HTTPException(401,"Invalid token")
    u=s.get(User,uid)
    if not u: raise HTTPException(401,"User not found")
    return u
def me_dep(authorization:Optional[str]=Header(default=None),s:Session=Depends(db)):
    if not authorization or not authorization.startswith("Bearer "): raise HTTPException(401,"Authorization required")
    return user_from_token(authorization[7:],s)
def pub(u):
    return {"id":u.id,"username":u.username,"tag":u.tag,"avatar_url":u.avatar_url,"status":u.status.value,"bio":u.bio}
def pubmsg(m,u):
    return {"id":m.id,"content":m.content,"user":pub(u),"created_at":m.created_at.isoformat()}
def member(s,sid,uid):
    if not s.exec(select(ServerMember).where(ServerMember.server_id==sid,ServerMember.user_id==uid)).first(): raise HTTPException(403,"Not a server member")
def channel_access(s,cid,uid):
    c=s.get(Channel,cid)
    if not c: raise HTTPException(404,"Channel not found")
    member(s,c.server_id,uid)
    return c
def dm_access(s,did,uid):
    d=s.get(DM,did)
    if not d or uid not in (d.user1_id,d.user2_id): raise HTTPException(404,"DM not found")
    return d

class Register(BaseModel):
    username:str=Field(min_length=3,max_length=32,pattern=r"^[A-Za-z0-9_.-]+$")
    password:str=Field(min_length=8,max_length=128)
class Login(BaseModel):
    username:str
    password:str
class ServerIn(BaseModel):
    name:str=Field(min_length=1,max_length=100)
    icon_url:Optional[str]=None
class ChannelIn(BaseModel):
    name:str=Field(min_length=1,max_length=100)
    type:ChannelType=ChannelType.TEXT
class FriendIn(BaseModel):
    username:str
class AcceptIn(BaseModel):
    request_id:int
class ProfileIn(BaseModel):
    bio:Optional[str]=Field(default=None,max_length=190)
    avatar_url:Optional[str]=None
    status:Optional[UserStatus]=None

@app.post("/register")
def register(x:Register,s:Session=Depends(db)):
    name=x.username.strip()
    if s.exec(select(User).where(User.username==name)).first(): raise HTTPException(409,"Username exists")
    u=User(username=name,tag=f"{secrets.randbelow(10000):04d}",password_hash=hash_pw(x.password))
    s.add(u);s.commit();s.refresh(u)
    return {"access_token":token(u.id),"token_type":"bearer","user":pub(u)}
@app.post("/login")
def login(x:Login,s:Session=Depends(db)):
    u=s.exec(select(User).where(User.username==x.username)).first()
    if not u or not verify_pw(x.password,u.password_hash): raise HTTPException(401,"Incorrect credentials")
    return {"access_token":token(u.id),"token_type":"bearer","user":pub(u)}
@app.get("/me")
def get_me(u:User=Depends(me_dep)): return pub(u)
@app.patch("/me")
def patch_me(x:ProfileIn,u:User=Depends(me_dep),s:Session=Depends(db)):
    for k,v in x.model_dump(exclude_unset=True).items(): setattr(u,k,v)
    s.add(u);s.commit();s.refresh(u);return pub(u)

@app.get("/friends")
def get_friends(u:User=Depends(me_dep),s:Session=Depends(db)):
    rows=s.exec(select(Friend).where((Friend.user_id==u.id)|(Friend.friend_id==u.id))).all()
    out=[]
    for r in rows:
        other=s.get(User,r.friend_id if r.user_id==u.id else r.user_id)
        if other: out.append({"request_id":r.id,"status":r.status.value,"direction":"outgoing" if r.user_id==u.id else "incoming","user":pub(other)})
    return out
@app.post("/friends/request")
def request_friend(x:FriendIn,u:User=Depends(me_dep),s:Session=Depends(db)):
    target=s.exec(select(User).where(User.username==x.username)).first()
    if not target: raise HTTPException(404,"User not found")
    if target.id==u.id: raise HTTPException(400,"Cannot add yourself")
    old=s.exec(select(Friend).where(((Friend.user_id==u.id)&(Friend.friend_id==target.id))|((Friend.user_id==target.id)&(Friend.friend_id==u.id)))).first()
    if old:
        if old.status==FriendStatus.PENDING and old.user_id==target.id:
            old.status=FriendStatus.ACCEPTED;s.add(old);s.commit();return {"success":True}
        raise HTTPException(409,"Relationship exists")
    r=Friend(user_id=u.id,friend_id=target.id);s.add(r);s.commit();s.refresh(r)
    return {"success":True,"request_id":r.id}
@app.post("/friends/accept")
def accept_friend(x:AcceptIn,u:User=Depends(me_dep),s:Session=Depends(db)):
    r=s.get(Friend,x.request_id)
    if not r: raise HTTPException(404,"Request not found")
    if r.friend_id!=u.id: raise HTTPException(403,"Forbidden")
    r.status=FriendStatus.ACCEPTED;s.add(r);s.commit();return {"success":True}
@app.delete("/friends/{rid}")
def remove_friend(rid:int,u:User=Depends(me_dep),s:Session=Depends(db)):
    r=s.get(Friend,rid)
    if not r: raise HTTPException(404,"Not found")
    if u.id not in (r.user_id,r.friend_id): raise HTTPException(403,"Forbidden")
    s.delete(r);s.commit();return {"success":True}

@app.post("/dm/{friend_id}")
def create_dm(friend_id:int,u:User=Depends(me_dep),s:Session=Depends(db)):
    rel=s.exec(select(Friend).where(Friend.status==FriendStatus.ACCEPTED,((Friend.user_id==u.id)&(Friend.friend_id==friend_id))|((Friend.user_id==friend_id)&(Friend.friend_id==u.id)))).first()
    if not rel: raise HTTPException(403,"You must be friends first")
    a,b=sorted((u.id,friend_id))
    d=s.exec(select(DM).where(DM.user1_id==a,DM.user2_id==b)).first()
    if not d: d=DM(user1_id=a,user2_id=b);s.add(d);s.commit();s.refresh(d)
    return {"id":d.id}
@app.get("/dm/{did}/messages")
def get_dm(did:int,limit:int=50,u:User=Depends(me_dep),s:Session=Depends(db)):
    d=dm_access(s,did,u.id)
    rows=s.exec(select(DMMessage).where(DMMessage.dm_id==did).order_by(DMMessage.id.desc()).limit(max(1,min(limit,100)))).all()
    return [pubmsg(m,s.get(User,m.user_id)) for m in reversed(rows)]

@app.get("/servers")
def get_servers(u:User=Depends(me_dep),s:Session=Depends(db)):
    rows=s.exec(select(ServerMember).where(ServerMember.user_id==u.id)).all()
    return [{"id":v.id,"name":v.name,"icon_url":v.icon_url,"owner_id":v.owner_id} for r in rows if (v:=s.get(Server,r.server_id))]
@app.post("/servers")
def create_server(x:ServerIn,u:User=Depends(me_dep),s:Session=Depends(db)):
    v=Server(name=x.name.strip(),owner_id=u.id,icon_url=x.icon_url);s.add(v);s.commit();s.refresh(v)
    s.add(ServerMember(server_id=v.id,user_id=u.id))
    s.add(Role(server_id=v.id,name="@everyone",permissions={"view_channels":True,"send_messages":True,"connect_voice":True}))
    s.add(Channel(server_id=v.id,name="general",type=ChannelType.TEXT,position=0))
    s.add(Channel(server_id=v.id,name="General",type=ChannelType.VOICE,position=1));s.commit()
    return {"id":v.id,"name":v.name,"icon_url":v.icon_url}
@app.get("/servers/{sid}")
def get_server(sid:int,u:User=Depends(me_dep),s:Session=Depends(db)):
    member(s,sid,u.id);v=s.get(Server,sid)
    channels=s.exec(select(Channel).where(Channel.server_id==sid).order_by(Channel.position)).all()
    members=s.exec(select(ServerMember).where(ServerMember.server_id==sid)).all()
    return {"id":v.id,"name":v.name,"icon_url":v.icon_url,"owner_id":v.owner_id,"channels":[{"id":c.id,"name":c.name,"type":c.type.value,"position":c.position} for c in channels],"members":[pub(z) for r in members if (z:=s.get(User,r.user_id))]}
@app.post("/servers/{sid}/channels")
def add_channel(sid:int,x:ChannelIn,u:User=Depends(me_dep),s:Session=Depends(db)):
    v=s.get(Server,sid)
    if not v: raise HTTPException(404,"Server not found")
    member(s,sid,u.id)
    if v.owner_id!=u.id: raise HTTPException(403,"Only owner can create channels")
    n=len(s.exec(select(Channel).where(Channel.server_id==sid)).all())
    c=Channel(server_id=sid,name=x.name.strip(),type=x.type,position=n);s.add(c);s.commit();s.refresh(c)
    return {"id":c.id,"name":c.name,"type":c.type.value}
@app.get("/channels/{cid}/messages")
def get_messages(cid:int,limit:int=50,u:User=Depends(me_dep),s:Session=Depends(db)):
    channel_access(s,cid,u.id)
    rows=s.exec(select(Message).where(Message.channel_id==cid).order_by(Message.id.desc()).limit(max(1,min(limit,100)))).all()
    return [pubmsg(m,s.get(User,m.user_id)) for m in reversed(rows)]

class Hub:
    def __init__(self): self.users={};self.socket_user={};self.voice={}
    async def connect(self,ws,uid):
        await ws.accept();self.users.setdefault(uid,set()).add(ws);self.socket_user[ws]=uid
    def disconnect(self,ws):
        uid=self.socket_user.pop(ws,None)
        if uid is not None:
            self.users.get(uid,set()).discard(ws)
            if not self.users.get(uid): self.users.pop(uid,None)
            for cid,room in list(self.voice.items()):
                if room.get(uid) is ws:
                    room.pop(uid,None)
                    if not room:self.voice.pop(cid,None)
    async def send(self,uid,data):
        for ws in list(self.users.get(uid,set())):
            try: await ws.send_json(data)
            except Exception:self.disconnect(ws)
    async def broadcast(self,ids,data):
        for uid in ids: await self.send(uid,data)
hub=Hub()

@app.websocket("/ws/{access_token}")
async def ws_endpoint(ws:WebSocket,access_token:str):
    with Session(engine) as s:
        try: uid=int(jwt.decode(access_token,SECRET,algorithms=["HS256"])["sub"])
        except (JWTError,ValueError,KeyError): await ws.close(code=1008);return
        u=s.get(User,uid)
        if not u: await ws.close(code=1008);return
        rels=s.exec(select(Friend).where(Friend.status==FriendStatus.ACCEPTED,(Friend.user_id==uid)|(Friend.friend_id==uid))).all()
        friend_ids={r.friend_id if r.user_id==uid else r.user_id for r in rels}
        await hub.connect(ws,uid);u.status=UserStatus.ONLINE;s.add(u);s.commit()
    await hub.broadcast(friend_ids,{"event":"presence","user_id":uid,"status":"online"})
    try:
        while True:
            data=await ws.receive_json()
            if not isinstance(data,dict):continue
            event=data.get("event")
            with Session(engine) as s:
                if event=="channel_message":
                    try:
                        cid=int(data.get("channel_id",0));content=str(data.get("content","")).strip()
                        if not content or len(content)>4000:continue
                        c=channel_access(s,cid,uid)
                        if c.type!=ChannelType.TEXT:continue
                    except (ValueError,HTTPException):continue
                    m=Message(channel_id=cid,user_id=uid,content=content);s.add(m);s.commit();s.refresh(m)
                    members=s.exec(select(ServerMember).where(ServerMember.server_id==c.server_id)).all()
                    await hub.broadcast({r.user_id for r in members},{"event":"new_message","channel_id":cid,"message":pubmsg(m,s.get(User,uid))})
                elif event=="dm_message":
                    try:
                        did=int(data.get("dm_id",0));content=str(data.get("content","")).strip()
                        if not content or len(content)>4000:continue
                        d=dm_access(s,did,uid)
                    except (ValueError,HTTPException):continue
                    m=DMMessage(dm_id=did,user_id=uid,content=content);s.add(m);s.commit();s.refresh(m)
                    await hub.broadcast({d.user1_id,d.user2_id},{"event":"new_dm_message","dm_id":did,"message":pubmsg(m,s.get(User,uid))})
                elif event=="set_status":
                    try:status=UserStatus(data.get("status"))
                    except (ValueError,TypeError):continue
                    u=s.get(User,uid);u.status=status;s.add(u);s.commit()
                    await hub.broadcast(friend_ids,{"event":"presence","user_id":uid,"status":status.value})
                elif event in ("voice_join","voice_leave"):
                    try:cid=int(data.get("channel_id",0))
                    except (ValueError,TypeError):continue
                    if event=="voice_join":
                        try:
                            c=channel_access(s,cid,uid)
                            if c.type!=ChannelType.VOICE:continue
                        except HTTPException:continue
                        room=hub.voice.setdefault(cid,{})
                        existing=[x for x in room if x!=uid];room[uid]=ws
                        await ws.send_json({"event":"voice_state","channel_id":cid,"members":existing})
                        for other,peer in list(room.items()):
                            if other!=uid:await peer.send_json({"event":"voice_user_joined","channel_id":cid,"user_id":uid})
                    else:
                        room=hub.voice.get(cid,{})
                        if room.get(uid) is ws:
                            room.pop(uid,None)
                            for peer in list(room.values()):await peer.send_json({"event":"voice_user_left","channel_id":cid,"user_id":uid})
                            if not room:hub.voice.pop(cid,None)
                elif event=="webrtc_signal":
                    try:cid=int(data.get("channel_id",0));target=int(data.get("target_id",0))
                    except (ValueError,TypeError):continue
                    signal=data.get("signal");room=hub.voice.get(cid,{})
                    if room.get(uid) is not ws or target not in room or not isinstance(signal,dict) or signal.get("type") not in ("offer","answer","ice-candidate"):continue
                    await room[target].send_json({"event":"webrtc_signal","channel_id":cid,"from_user":uid,"signal":signal})
    except WebSocketDisconnect:pass
    except Exception:log.exception("WebSocket failure for user %s",uid)
    finally:
        hub.disconnect(ws)
        with Session(engine) as s:
            u=s.get(User,uid)
            if u and not hub.users.get(uid):
                u.status=UserStatus.OFFLINE;s.add(u);s.commit()
                rels=s.exec(select(Friend).where(Friend.status==FriendStatus.ACCEPTED,(Friend.user_id==uid)|(Friend.friend_id==uid))).all()
                ids={r.friend_id if r.user_id==uid else r.user_id for r in rels}
                await hub.broadcast(ids,{"event":"presence","user_id":uid,"status":"offline"})

@app.get("/health")
def health():return {"status":"ok","application":"BazCord"}
@app.get("/")
def index():return FileResponse("frontend/index.html")
app.mount("/static",StaticFiles(directory="frontend"),name="static")
