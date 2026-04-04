# backend/api/routes/auth.py
"""
JWT Authentication — login, register, token refresh.
Secures /scan and /explain endpoints for the browser extension and dashboard.
"""

from fastapi import APIRouter, HTTPException, Depends, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel, EmailStr
from passlib.context import CryptContext
from jose import JWTError, jwt
from datetime import datetime, timedelta
from typing import Optional
import os
import logging

router = APIRouter()
logger = logging.getLogger(__name__)

# ── Config ────────────────────────────────────────────────────────────────────
SECRET_KEY  = os.getenv("SECRET_KEY", "dev-secret-change-in-production")
ALGORITHM   = os.getenv("ALGORITHM", "HS256")
ACCESS_TTL  = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "30"))
REFRESH_TTL = 60 * 24 * 7   # 7 days

# Use pbkdf2_sha256 to avoid bcrypt backend incompatibilities on some
# environments (notably Python 3.12 + recent bcrypt builds).
pwd_ctx = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/v1/auth/login")

# ── Schemas ───────────────────────────────────────────────────────────────────

class UserCreate(BaseModel):
    email: EmailStr
    password: str
    name: Optional[str] = None

class UserResponse(BaseModel):
    id:    str
    email: str
    name:  Optional[str]
    tier:  str = "free"   # free | pro | enterprise

class TokenResponse(BaseModel):
    access_token:  str
    refresh_token: str
    token_type:    str = "bearer"
    expires_in:    int = ACCESS_TTL * 60

class RefreshRequest(BaseModel):
    refresh_token: str

# ── Helpers ───────────────────────────────────────────────────────────────────

def hash_password(password: str) -> str:
    return pwd_ctx.hash(password)

def verify_password(plain: str, hashed: str) -> bool:
    return pwd_ctx.verify(plain, hashed)

def create_token(data: dict, expires_delta: timedelta) -> str:
    payload = data.copy()
    payload["exp"] = datetime.utcnow() + expires_delta
    payload["iat"] = datetime.utcnow()
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)

def create_access_token(user_id: str, email: str) -> str:
    return create_token(
        {"sub": user_id, "email": email, "type": "access"},
        timedelta(minutes=ACCESS_TTL),
    )

def create_refresh_token(user_id: str) -> str:
    return create_token(
        {"sub": user_id, "type": "refresh"},
        timedelta(minutes=REFRESH_TTL),
    )

async def get_current_user(token: str = Depends(oauth2_scheme)) -> dict:
    """FastAPI dependency — validates JWT and returns user payload."""
    credentials_exc = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id: str = payload.get("sub")
        token_type: str = payload.get("type")
        if user_id is None or token_type != "access":
            raise credentials_exc
        return {"user_id": user_id, "email": payload.get("email")}
    except JWTError:
        raise credentials_exc

# ── Endpoints ─────────────────────────────────────────────────────────────────

@router.post("/auth/register", response_model=TokenResponse, status_code=201)
async def register(body: UserCreate):
    """
    Register a new user. In production, stores to PostgreSQL.
    Returns access + refresh tokens immediately (no email verification for MVP).
    """
    # TODO: check email not already registered in DB
    # TODO: store hashed password in users table
    hashed_pw = hash_password(body.password)
    user_id   = f"usr_{abs(hash(body.email))}"

    logger.info(f"New user registered: {body.email}")

    return TokenResponse(
        access_token=create_access_token(user_id, body.email),
        refresh_token=create_refresh_token(user_id),
    )


@router.post("/auth/login", response_model=TokenResponse)
async def login(form: OAuth2PasswordRequestForm = Depends()):
    """
    Authenticate with email + password.
    Returns access (30 min) + refresh (7 days) tokens.
    """
    # TODO: query DB for user by form.username (email)
    # TODO: verify_password(form.password, db_user.hashed_password)

    # Dev shortcut: accept any credentials in DEBUG mode
    if os.getenv("DEBUG", "False").lower() == "true":
        user_id = f"usr_{abs(hash(form.username))}"
        logger.warning(f"DEBUG login accepted for: {form.username}")
        return TokenResponse(
            access_token=create_access_token(user_id, form.username),
            refresh_token=create_refresh_token(user_id),
        )

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Incorrect email or password",
    )


@router.post("/auth/refresh", response_model=TokenResponse)
async def refresh_token(body: RefreshRequest):
    """Exchange a valid refresh token for a new access token."""
    try:
        payload = jwt.decode(body.refresh_token, SECRET_KEY, algorithms=[ALGORITHM])
        if payload.get("type") != "refresh":
            raise ValueError("Not a refresh token")
        user_id = payload["sub"]
        email   = payload.get("email", "")
    except (JWTError, ValueError):
        raise HTTPException(status_code=401, detail="Invalid refresh token")

    return TokenResponse(
        access_token=create_access_token(user_id, email),
        refresh_token=create_refresh_token(user_id),   # rotate refresh token
    )


@router.get("/auth/me", response_model=UserResponse)
async def get_me(current_user: dict = Depends(get_current_user)):
    """Return the current authenticated user's profile."""
    return UserResponse(
        id=current_user["user_id"],
        email=current_user["email"],
        name=None,
        tier="free",
    )


@router.post("/auth/logout")
async def logout(current_user: dict = Depends(get_current_user)):
    """
    Invalidate the current token.
    In production: add token jti to Redis blacklist with TTL = ACCESS_TTL.
    """
    # await redis.setex(f"blacklist:{jti}", ACCESS_TTL * 60, "1")
    logger.info(f"User logged out: {current_user['email']}")
    return {"message": "Logged out successfully"}
