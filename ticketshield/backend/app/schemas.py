from pydantic import BaseModel, EmailStr, Field

class RegisterIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    email: EmailStr
    password: str = Field(min_length=10, max_length=128)

class LoginIn(BaseModel):
    email: EmailStr
    password: str

class EventOut(BaseModel):
    id: int
    title: str
    venue: str
    city: str
    starts_at: str
    description: str
    price_cents: int
    capacity: int
    tickets_sold: int = 0

class CheckoutIn(BaseModel):
    event_id: int

class CheckinIn(BaseModel):
    token: str
