import os, time
from collections import defaultdict, deque
from datetime import datetime, timezone
from fastapi import FastAPI, Depends, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from sqlalchemy import func
from .database import Base, engine, get_db, SessionLocal
from .models import User, Event, Ticket, SecurityEvent
from .schemas import RegisterIn, LoginIn, EventOut, CheckoutIn, CheckinIn
from .security import hash_password, verify_password, create_access_token, get_current_user, require_admin, new_ticket_token, token_digest

app = FastAPI(title="TicketShield API", version="1.0.0", description="Event ticketing and security monitoring MVP")
origins = os.getenv("CORS_ORIGINS", "http://localhost:5173").split(",")
app.add_middleware(CORSMiddleware, allow_origins=origins, allow_credentials=True, allow_methods=["*"], allow_headers=["*"])

# Simple in-memory rate limiter for the demo. Use Redis/API gateway in production.
requests_by_ip = defaultdict(deque)
def rate_check(request: Request, limit=30, window=60):
    ip = request.client.host if request.client else "unknown"
    now = time.time()
    q = requests_by_ip[ip]
    while q and q[0] < now-window: q.popleft()
    if len(q) >= limit:
        raise HTTPException(status_code=429, detail="Too many requests. Please slow down.")
    q.append(now)
    return ip

def log_security(db, kind, severity, detail, ip="unknown", user_id=None):
    db.add(SecurityEvent(kind=kind, severity=severity, detail=detail, ip_address=ip, user_id=user_id))
    db.commit()

@app.on_event("startup")
def startup():
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        admin = db.query(User).filter_by(email="admin@ticketshield.local").first()
        if not admin:
            db.add(User(name="TicketShield Admin", email="admin@ticketshield.local", password_hash=hash_password("ChangeMe123!"), role="admin"))
        if db.query(Event).count() == 0:
            db.add_all([
                Event(title="Tampa Bay Tech & Security Summit", venue="Tampa Convention Center", city="Tampa, FL", starts_at="2027-03-18 09:00", description="A full day of cybersecurity, cloud, and technology sessions.", price_cents=7900, capacity=500),
                Event(title="Houston Live Music Night", venue="Bayou Music Hall", city="Houston, TX", starts_at="2027-04-09 19:30", description="An evening of live music and local performers.", price_cents=4500, capacity=350),
                Event(title="Future of AI Conference", venue="Innovation Hall", city="Houston, TX", starts_at="2027-05-21 10:00", description="Explore practical AI, automation, and responsible innovation.", price_cents=9900, capacity=250),
            ])
        db.commit()
    finally:
        db.close()

@app.get("/api/health")
def health():
    return {"status": "ok", "service": "TicketShield API"}

@app.post("/api/auth/register")
def register(data: RegisterIn, request: Request, db: Session = Depends(get_db)):
    ip = rate_check(request, 10)
    email = data.email.lower()
    if db.query(User).filter(func.lower(User.email)==email).first():
        log_security(db, "duplicate_registration", "medium", f"Registration attempted for existing email {email}", ip)
        raise HTTPException(status_code=409, detail="An account with this email already exists")
    user = User(name=data.name, email=email, password_hash=hash_password(data.password))
    db.add(user); db.commit(); db.refresh(user)
    return {"access_token": create_access_token(user), "token_type": "bearer", "user": {"id": user.id, "name": user.name, "email": user.email, "role": user.role}}

@app.post("/api/auth/login")
def login(data: LoginIn, request: Request, db: Session = Depends(get_db)):
    ip = rate_check(request, 12)
    user = db.query(User).filter(func.lower(User.email)==data.email.lower()).first()
    if not user or not verify_password(data.password, user.password_hash):
        log_security(db, "failed_login", "high", f"Failed login for {data.email}", ip, user.id if user else None)
        raise HTTPException(status_code=401, detail="Incorrect email or password")
    return {"access_token": create_access_token(user), "token_type": "bearer", "user": {"id": user.id, "name": user.name, "email": user.email, "role": user.role}}

@app.get("/api/me")
def me(user: User = Depends(get_current_user)):
    return {"id": user.id, "name": user.name, "email": user.email, "role": user.role}

@app.get("/api/events", response_model=list[EventOut])
def events(db: Session = Depends(get_db)):
    result = []
    for event in db.query(Event).order_by(Event.id.desc()).all():
        sold = db.query(Ticket).filter_by(event_id=event.id).count()
        result.append(EventOut(id=event.id, title=event.title, venue=event.venue, city=event.city, starts_at=event.starts_at, description=event.description, price_cents=event.price_cents, capacity=event.capacity, tickets_sold=sold))
    return result

@app.post("/api/checkout")
def checkout(data: CheckoutIn, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    ip = rate_check(request, 8)
    event = db.get(Event, data.event_id)
    if not event: raise HTTPException(status_code=404, detail="Event not found")
    sold = db.query(Ticket).filter_by(event_id=event.id).count()
    if sold >= event.capacity: raise HTTPException(status_code=409, detail="This event is sold out")
    recent = db.query(Ticket).filter(Ticket.user_id==user.id, Ticket.created_at >= datetime.now(timezone.utc).replace(tzinfo=None)).count()
    if recent >= 4:
        log_security(db, "rapid_ticket_purchases", "high", f"User {user.email} attempted more than four rapid purchases", ip, user.id)
        raise HTTPException(status_code=429, detail="Purchase limit reached. Please contact the organizer.")
    # Demo risk signal: very rapid repeat checkout attempts are logged for review.
    token = new_ticket_token()
    ticket = Ticket(event_id=event.id, user_id=user.id, token_hash=token_digest(token))
    db.add(ticket); db.commit(); db.refresh(ticket)
    log_security(db, "ticket_issued", "low", f"Ticket issued for event #{event.id}", ip, user.id)
    return {"ticket_id": ticket.id, "event": event.title, "ticket_token": token, "status": "valid", "message": "Demo ticket issued. No payment was collected."}

@app.get("/api/my-tickets")
def my_tickets(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    tickets = db.query(Ticket).filter_by(user_id=user.id).order_by(Ticket.id.desc()).all()
    return [{"id": t.id, "event": t.event.title, "venue": t.event.venue, "starts_at": t.event.starts_at, "status": "used" if t.checked_in else t.status} for t in tickets]

@app.post("/api/tickets/check-in")
def checkin(data: CheckinIn, request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    ip = rate_check(request, 60)
    ticket = db.query(Ticket).filter_by(token_hash=token_digest(data.token)).first()
    if not ticket:
        log_security(db, "invalid_ticket_scan", "high", "Unknown or forged ticket token scanned", ip, admin.id)
        raise HTTPException(status_code=404, detail="Ticket is invalid")
    if ticket.checked_in:
        log_security(db, "duplicate_ticket_scan", "high", f"Ticket #{ticket.id} scanned more than once", ip, admin.id)
        raise HTTPException(status_code=409, detail="Ticket has already been used")
    ticket.checked_in = True
    db.commit()
    log_security(db, "ticket_checkin", "low", f"Ticket #{ticket.id} checked in", ip, admin.id)
    return {"status": "valid", "event": ticket.event.title, "ticket_id": ticket.id, "checked_in": True}

@app.get("/api/admin/overview")
def admin_overview(admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    return {
        "users": db.query(User).count(),
        "tickets": db.query(Ticket).count(),
        "events": db.query(Event).count(),
        "high_alerts": db.query(SecurityEvent).filter_by(severity="high").count(),
        "blocked_or_flagged": db.query(SecurityEvent).filter(SecurityEvent.kind.in_(["failed_login","invalid_ticket_scan","duplicate_ticket_scan","rapid_ticket_purchases"])).count()
    }

@app.get("/api/admin/security-events")
def security_events(admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    rows = db.query(SecurityEvent).order_by(SecurityEvent.id.desc()).limit(100).all()
    return [{"id": x.id, "kind": x.kind, "severity": x.severity, "detail": x.detail, "ip_address": x.ip_address, "created_at": x.created_at.isoformat()} for x in rows]

@app.get("/api/admin/tickets")
def admin_tickets(admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    rows = db.query(Ticket).order_by(Ticket.id.desc()).limit(100).all()
    return [{"id": t.id, "event": t.event.title, "customer": t.owner.email, "status": "used" if t.checked_in else t.status, "created_at": t.created_at.isoformat()} for t in rows]
