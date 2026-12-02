import asyncio
import json
import os
from datetime import datetime, timedelta, timezone
from typing import Optional

import jwt
from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.responses import RedirectResponse, StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from passlib.context import CryptContext
from pydantic import BaseModel
from sqlalchemy import Column, ForeignKey, Integer, String, UniqueConstraint, create_engine
from sqlalchemy.orm import Session, declarative_base, sessionmaker

SECRET_KEY = "super-secret-key-change-me"
ALGORITHM = "HS256"
DATABASE_URL = "sqlite:///./taxi.db"

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
security = HTTPBearer(auto_error=False)

app = FastAPI()


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    password_hash = Column(String, nullable=False)
    role = Column(String, nullable=False)


class Order(Base):
    __tablename__ = "orders"
    id = Column(Integer, primary_key=True, index=True)
    passenger_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    driver_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    origin = Column(String, nullable=False)
    destination = Column(String, nullable=False)
    price = Column(Integer, nullable=False)
    status = Column(String, default="open", nullable=False)


class Offer(Base):
    __tablename__ = "offers"
    id = Column(Integer, primary_key=True, index=True)
    order_id = Column(Integer, ForeignKey("orders.id"), nullable=False)
    driver_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    price = Column(Integer, nullable=False)
    eta_minutes = Column(Integer, nullable=False)
    __table_args__ = (UniqueConstraint("order_id", "driver_id", name="uq_order_driver"),)


Base.metadata.create_all(bind=engine)


class SSEManager:
    def __init__(self):
        self.connections: dict[int, list[asyncio.Queue]] = {}

    async def connect(self, user_id: int) -> asyncio.Queue:
        q = asyncio.Queue()
        self.connections.setdefault(user_id, []).append(q)
        return q

    def disconnect(self, user_id: int, q: asyncio.Queue):
        if user_id in self.connections and q in self.connections[user_id]:
            self.connections[user_id].remove(q)

    async def send_to_user(self, user_id: int, event: str, data: dict):
        for q in self.connections.get(user_id, []):
            await q.put({"event": event, "data": data})

    async def send_to_role(self, db: Session, role: str, event: str, data: dict):
        users = db.query(User).filter(User.role == role).all()
        for u in users:
            await self.send_to_user(u.id, event, data)


sse = SSEManager()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def create_token(user: User) -> str:
    payload = {
        "sub": str(user.id),
        "username": user.username,
        "role": user.role,
        "exp": datetime.now(timezone.utc) + timedelta(hours=12),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def decode_token(token: str, db: Session) -> User:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id = int(payload.get("sub"))
    except Exception:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")
    return user


def get_current_user(
    creds: Optional[HTTPAuthorizationCredentials] = Depends(security),
    db: Session = Depends(get_db),
) -> User:
    if not creds:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing token")
    return decode_token(creds.credentials, db)


def require_role(role: str):
    def checker(user: User = Depends(get_current_user)):
        if user.role != role:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Forbidden role")
        return user

    return checker


class AuthIn(BaseModel):
    username: str
    password: str
    role: Optional[str] = "passenger"


class OrderIn(BaseModel):
    origin: str
    destination: str
    price: int


class OfferIn(BaseModel):
    price: int
    eta_minutes: int
@app.post("/api/register")
def register(data: AuthIn, db: Session = Depends(get_db)):
    if data.role not in ("passenger", "driver"):
        raise HTTPException(400, "Invalid role")
    if db.query(User).filter(User.username == data.username).first():
        raise HTTPException(400, "Username already exists")
    user = User(
        username=data.username,
        password_hash=pwd_context.hash(data.password),
        role=data.role,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return {"token": create_token(user), "role": user.role, "username": user.username}


@app.post("/api/login")
def login(data: AuthIn, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == data.username).first()
    if not user or not pwd_context.verify(data.password, user.password_hash):
        raise HTTPException(401, "Bad credentials")
    return {"token": create_token(user), "role": user.role, "username": user.username}


@app.post("/api/orders")
async def create_order(
    data: OrderIn,
    user: User = Depends(require_role("passenger")),
    db: Session = Depends(get_db),
):
    order = Order(
        passenger_id=user.id,
        origin=data.origin,
        destination=data.destination,
        price=data.price,
    )
    db.add(order)
    db.commit()
    db.refresh(order)

    await sse.send_to_role(
        db,
        "driver",
        "order_created",
        {"id": order.id, "origin": order.origin, "destination": order.destination, "price": order.price},
    )
    return {"id": order.id}


@app.get("/api/orders/my")
def get_my_orders(user: User = Depends(require_role("passenger")), db: Session = Depends(get_db)):
    orders = db.query(Order).filter(Order.passenger_id == user.id).order_by(Order.id.desc()).all()
    res = []
    for o in orders:
        offers = (
            db.query(Offer, User.username)
            .join(User, Offer.driver_id == User.id)
            .filter(Offer.order_id == o.id)
            .all()
        )
        res.append(
            {
                "id": o.id,
                "origin": o.origin,
                "destination": o.destination,
                "price": o.price,
                "status": o.status,
                "driver_id": o.driver_id,
                "offers": [
                    {"id": off.id, "driver_id": off.driver_id, "driver_name": uname, "price": off.price, "eta": off.eta_minutes}
                    for off, uname in offers
                ],
            }
        )
    return res


@app.post("/api/orders/{order_id}/accept/{offer_id}")
async def accept_offer(
    order_id: int,
    offer_id: int,
    user: User = Depends(require_role("passenger")),
    db: Session = Depends(get_db),
):
    order = db.query(Order).filter(Order.id == order_id).first()
    if not order or order.passenger_id != user.id:
        raise HTTPException(403, "Not your order")
    if order.status != "open":
        raise HTTPException(400, "Order is not open")

    offer = db.query(Offer).filter(Offer.id == offer_id, Offer.order_id == order_id).first()
    if not offer:
        raise HTTPException(404, "Offer not found")

    order.status = "assigned"
    order.driver_id = offer.driver_id
    order.price = offer.price
    db.commit()

    await sse.send_to_user(offer.driver_id, "offer_accepted", {"order_id": order.id})
    await sse.send_to_role(db, "driver", "order_closed", {"order_id": order.id, "chosen_driver_id": offer.driver_id})
    return {"ok": True}


@app.post("/api/orders/{order_id}/cancel")
async def cancel_order(
    order_id: int,
    user: User = Depends(require_role("passenger")),
    db: Session = Depends(get_db),
):
    order = db.query(Order).filter(Order.id == order_id).first()
    if not order or order.passenger_id != user.id:
        raise HTTPException(403, "Not your order")
    if order.status in ("completed", "cancelled"):
        raise HTTPException(400, "Cannot cancel")

    order.status = "cancelled"
    db.commit()
    await sse.send_to_role(db, "driver", "order_closed", {"order_id": order.id})
    return {"ok": True}


@app.get("/api/orders/available")
def get_available_orders(user: User = Depends(require_role("driver")), db: Session = Depends(get_db)):
    orders = (
        db.query(Order)
        .filter((Order.status == "open") | ((Order.status == "assigned") & (Order.driver_id == user.id)))
        .order_by(Order.id.desc())
        .all()
    )

    my_offers = {o.order_id for o in db.query(Offer).filter(Offer.driver_id == user.id).all()}
    return [
        {
            "id": o.id,
            "origin": o.origin,
            "destination": o.destination,
            "price": o.price,
            "status": o.status,
            "is_mine": o.driver_id == user.id,
            "already_offered": o.id in my_offers,
        }
        for o in orders
    ]


@app.post("/api/orders/{order_id}/offers")
async def create_offer(
    order_id: int,
    data: OfferIn,
    user: User = Depends(require_role("driver")),
    db: Session = Depends(get_db),
):
    order = db.query(Order).filter(Order.id == order_id).first()
    if not order or order.status != "open":
        raise HTTPException(400, "Order not available")

    exists = db.query(Offer).filter(Offer.order_id == order_id, Offer.driver_id == user.id).first()
    if exists:
        raise HTTPException(400, "You already sent an offer")

    offer = Offer(order_id=order_id, driver_id=user.id, price=data.price, eta_minutes=data.eta_minutes)
    db.add(offer)
    db.commit()
    db.refresh(offer)

    await sse.send_to_user(
        order.passenger_id,
        "new_offer",
        {"order_id": order.id, "driver_name": user.username, "price": offer.price, "eta": offer.eta_minutes},
    )
    return {"ok": True}


@app.post("/api/orders/{order_id}/complete")
async def complete_order(
    order_id: int,
    user: User = Depends(require_role("driver")),
    db: Session = Depends(get_db),
):
    order = db.query(Order).filter(Order.id == order_id).first()
    if not order or order.driver_id != user.id:
        raise HTTPException(403, "Not your order")
    if order.status != "assigned":
        raise HTTPException(400, "Order is not active")

    order.status = "completed"
    db.commit()
    await sse.send_to_user(order.passenger_id, "order_completed", {"order_id": order.id})
    return {"ok": True}


@app.get("/api/events")
async def events(token: str = Query(...), db: Session = Depends(get_db)):
    user = decode_token(token, db)
    queue = await sse.connect(user.id)

    async def event_generator():
        try:
            while True:
                msg = await queue.get()
                yield "event: " + msg["event"] + "\ndata: " + json.dumps(msg["data"]) + "\n\n"
        except asyncio.CancelledError:
            sse.disconnect(user.id, queue)

    return StreamingResponse(event_generator(), media_type="text/event-stream")


if os.path.isdir("static"):
    app.mount("/static", StaticFiles(directory="static"), name="static")


@app.get("/")
def root():
    return RedirectResponse("/static/index.html")
if __name__ == "__main__":
    import uvicorn

    print("\n==========================================")
    print("Вась, сайт запущен! Жми по ссылке:")
    print("http://127.0.0.1:8000")
    print("==========================================\n")

    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)

