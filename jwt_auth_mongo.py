# from bson.objectid import ObjectId
from datetime import datetime, timedelta, timezone

from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from jose import jwt
from passlib.context import CryptContext
from pydantic import BaseModel
from pymongo import MongoClient


# Database setup
DATABASE_URL = "mongodb://admin:password@localhost:27017"

# Password hashing
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# JWT Token configuration
SECRET_KEY = "your_secret_key"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/login")


class UserSignup(BaseModel):
    username: str
    password: str
    email: str


# Dependency to get DB session
def get_db():
    client = MongoClient(DATABASE_URL)
    db = client.test_jwt_auth
    _ = db.users
    try:
        yield db
    finally:
        client.close()


# Utility functions
def get_password_hash(password: str):
    return pwd_context.hash(password)


def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)


def create_access_token(data: dict, expires_delta: timedelta | None = None):
    now = datetime.now(timezone.utc)
    expires = now + (expires_delta or timedelta(hours=1))
    data["exp"] = expires
    return jwt.encode(data, SECRET_KEY, algorithm=ALGORITHM)


def get_user_by_username(db, username: str):
    return db.users.find_one({"username": username})


def get_user_by_email(db, email: str):
    return db.users.find_one({"email": email})


# FastAPI app
app = FastAPI()


@app.post("/signup")
def signup(details: UserSignup, db: MongoClient = Depends(get_db)):

    if get_user_by_username(db, details.username):
        raise HTTPException(status_code=400, detail="Username already registered")
    if get_user_by_email(db, details.email):
        raise HTTPException(status_code=400, detail="Email already registered")

    hashed_password = get_password_hash(details.password)
    new_user = {
        "username": details.username,
        "email": details.email,
        "hashed_password": hashed_password
    }
    db.users.insert_one(new_user)

    return {"message": "User created successfully"}


@app.post("/login")
def login(
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: MongoClient = Depends(get_db)
):
    user = get_user_by_username(db, form_data.username)
    verified = verify_password(form_data.password, user["hashed_password"])
    if not user or not verified:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials"
        )
    access_token = create_access_token(data={"sub": user["username"]})
    return {"access_token": access_token, "token_type": "bearer"}


@app.post("/logout")
def logout():
    # Frontend needs to discard token
    return {"message": "Logout successful"}


@app.post("/reset-password")
def reset_password(
    email: str,
    new_password: str,
    db: MongoClient = Depends(get_db)
):
    user = get_user_by_email(db, email)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    user["hashed_password"] = get_password_hash(new_password)
    db.commit()
    return {"message": "Password reset successful"}
