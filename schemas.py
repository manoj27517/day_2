from typing import Optional
from pydantic import BaseModel


# ---------- BOOK SCHEMAS ----------

class BookBase(BaseModel):
    title: str
    author: str
    price: Optional[int] = None
    stock: int


class BookCreate(BookBase):
    pass


class BookResponse(BookBase):
    id: int

    class Config:
        orm_mode = True


# ---------- AUTH / USER SCHEMAS ----------

class UserCreate(BaseModel):
    username: str
    password: str


class UserResponse(BaseModel):
    id: int
    username: str

    class Config:
        orm_mode = True


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"
