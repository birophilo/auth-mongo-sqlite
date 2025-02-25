from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from passlib.context import CryptContext
from jose import jwt
from datetime import datetime, timedelta
from typing import Optional
from pymongo import MongoClient
from bson.objectid import ObjectId

# Database setup
DATABASE_URL = "mongodb://localhost:27017"
client = MongoClient(DATABASE_URL)
db = client.test_jwt_auth
users_collection = db.users

# Password hashing
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# JWT Token configuration
SECRET_KEY = "your_secret_key"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/login")


# Utility functions
def get_password_hash(password: str):
    return pwd_context.hash(password)


def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    expire = datetime.now(datetime.UTC) + (expires_delta or timedelta(minutes=15))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def get_user_by_username(username: str):
    return users_collection.find_one({"username": username})


def get_user_by_email(email: str):
    return users_collection.find_one({"email": email})


# FastAPI app
app = FastAPI()


@app.post("/signup")
def signup(username: str, email: str, password: str):
    if get_user_by_username(username) or get_user_by_email(email):
        raise HTTPException(
            status_code=400,
            detail="Username or Email already registered"
        )
    hashed_password = get_password_hash(password)
    new_user = {
        "username": username,
        "email": email,
        "hashed_password": hashed_password
    }
    users_collection.insert_one(new_user)
    return {"message": "User created successfully"}


@app.post("/login")
def login(form_data: OAuth2PasswordRequestForm = Depends()):
    user = get_user_by_username(form_data.username)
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
    # Tokens are stateless, so frontend should just discard it.
    return {"message": "Logout successful"}


@app.post("/reset-password")
def reset_password(email: str, new_password: str):
    user = get_user_by_email(email)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    hashed_password = get_password_hash(new_password)
    users_collection.update_one({"_id": user["_id"]}, {"$set": {"hashed_password": hashed_password}})
    return {"message": "Password reset successful"}
