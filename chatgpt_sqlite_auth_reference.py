from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from passlib.context import CryptContext
from jose import jwt
from datetime import datetime, timedelta
from typing import Optional
from sqlalchemy.orm import Session
from sqlalchemy import create_engine, Column, Integer, String
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from pydantic import BaseModel

# Database setup
DATABASE_URL = "sqlite:///./test.db"
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

# Password hashing
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# JWT Token configuration
SECRET_KEY = "your_secret_key"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/login")


# User model
class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True)
    email = Column(String, unique=True, index=True)
    hashed_password = Column(String)
    reset_token = Column(String, nullable=True)


Base.metadata.create_all(bind=engine)


class UserSignup(BaseModel):
    username: str
    password: str
    email: str


# Dependency to get DB session
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# Utility functions
def get_password_hash(password: str):
    return pwd_context.hash(password)


def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)


def create_access_token(data: dict, expires_delta: timedelta | None = None):
    to_encode = data.copy()
    now = datetime.now(datetime.timezone.utc)
    expires = now + (expires_delta or timedelta(minutes=15))
    to_encode["exp"] = expires
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def get_user_by_username(db: Session, username: str):
    return db.query(User).filter(User.username == username).first()


def get_user_by_email(db: Session, email: str):
    return db.query(User).filter(User.email == email).first()


# FastAPI app
app = FastAPI()


# NOTE: CHATGPT created this, which works from the /docs UI
# BUT IT REQUIRES A URL QUERY STRING!
# Which is surely insane for sending a password
# POST /signup?username=somename&email=my%40email.com&password=ldfksjdlf%3Bskdj
# @app.post("/signup")
# def signup(
#     username: str,
#     email: str,
#     password: str,
#     db: Session = Depends(get_db)
# ):
#     if get_user_by_username(db, username) or get_user_by_email(db, email):
#         raise HTTPException(
#             status_code=400,
#             detail="Username or Email already registered"
#         )
#     hashed_password = get_password_hash(password)
#     new_user = User(
#         username=username,
#         email=email,
#         hashed_password=hashed_password
#     )
#     db.add(new_user)
#     db.commit()
#     return {"message": "User created successfully"}


@app.post("/signup")
def signup(details: UserSignup, db: Session = Depends(get_db)):

    if get_user_by_username(db, details.username):
        raise HTTPException(status_code=400, detail="Username already registered")
    if get_user_by_email(db, details.email):
        raise HTTPException(status_code=400, detail="Email already registered")

    new_user = User(
        username=details.username,
        email=details.email,
        hashed_password=get_password_hash(details.password)
    )

    db.add(new_user)
    db.commit()

    return {"message": "User created successfully"}


@app.post("/login")
def login(
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db)
):
    user = get_user_by_username(db, form_data.username)
    verified = verify_password(form_data.password, user.hashed_password)
    if not user or not verified:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials"
        )
    access_token = create_access_token(data={"sub": user.username})
    return {"access_token": access_token, "token_type": "bearer"}


@app.post("/logout")
def logout():
    # Frontend needs to discard token
    return {"message": "Logout successful"}


@app.post("/reset-password")
def reset_password(
    email: str,
    new_password: str,
    db: Session = Depends(get_db)
):
    user = get_user_by_email(db, email)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    user.hashed_password = get_password_hash(new_password)
    db.commit()
    return {"message": "Password reset successful"}
