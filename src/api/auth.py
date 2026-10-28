"""
auth.py — Sistema de autenticación JWT para el NIDS.

Provee registro, login y verificación de tokens JWT
usando passlib para hashing de contraseñas y python-jose para JWT.

Endpoints:
    POST /api/auth/register  — Registro de nuevo usuario
    POST /api/auth/login     — Login (retorna JWT)
    GET  /api/auth/me        — Perfil del usuario autenticado
"""

from __future__ import annotations

import logging
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field, field_validator

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from src.api.database import get_database  # noqa: E402

log = logging.getLogger(__name__)

# ──────────────────────────────────────────────
# Configuración JWT
# ──────────────────────────────────────────────

JWT_SECRET_KEY = os.environ.get("NIDS_JWT_SECRET", "nids-super-secret-key-change-in-production-2026")
JWT_ALGORITHM = "HS256"
JWT_EXPIRATION_HOURS = int(os.environ.get("NIDS_JWT_EXPIRATION_HOURS", "24"))

# ──────────────────────────────────────────────
# Utilidades de hashing y JWT
# ──────────────────────────────────────────────

# --- Password hashing ---
import bcrypt  # noqa: E402

def hash_password(password: str) -> str:
    """Genera un hash bcrypt de la contraseña."""
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
    return hashed.decode('utf-8')


def verify_password(plain: str, hashed: str) -> bool:
    """Verifica una contraseña contra su hash bcrypt."""
    return bcrypt.checkpw(plain.encode('utf-8'), hashed.encode('utf-8'))


# --- JWT tokens ---
from jose import jwt, JWTError  # noqa: E402


def create_token(user_id: int, username: str, role: str) -> str:
    """Crea un token JWT firmado con HS256."""
    payload = {
        "sub": str(user_id),
        "username": username,
        "role": role,
        "exp": datetime.now(timezone.utc) + timedelta(hours=JWT_EXPIRATION_HOURS),
        "iat": datetime.now(timezone.utc),
    }
    return jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)


def decode_token(token: str) -> dict | None:
    """Decodifica y valida un token JWT. Retorna None si es inválido."""
    try:
        payload = jwt.decode(token, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
        return payload
    except JWTError:
        return None



# ──────────────────────────────────────────────
# Schemas Pydantic
# ──────────────────────────────────────────────

class RegisterRequest(BaseModel):
    """Request de registro de usuario."""
    username: str = Field(..., min_length=3, max_length=50)
    email: str = Field(..., min_length=5, max_length=100)
    password: str = Field(..., min_length=6, max_length=100)
    full_name: str = Field("", max_length=100)

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        if "@" not in v or "." not in v.split("@")[-1]:
            raise ValueError("Email inválido")
        return v.lower().strip()

    @field_validator("username")
    @classmethod
    def validate_username(cls, v: str) -> str:
        if not v.isalnum() and "_" not in v:
            raise ValueError("Username solo puede contener letras, números y guion bajo")
        return v.lower().strip()


class LoginRequest(BaseModel):
    """Request de login."""
    username: str = Field(...)
    password: str = Field(...)


class AuthResponse(BaseModel):
    """Respuesta de autenticación exitosa."""
    token: str
    token_type: str = "bearer"
    user: UserPublic


class UserPublic(BaseModel):
    """Datos públicos del usuario (sin password_hash)."""
    id: int
    username: str
    email: str
    full_name: str = ""
    role: str = "analyst"
    is_active: int = 1
    created_at: str = ""
    last_login: str | None = None


# Reordenar para que AuthResponse pueda usar UserPublic
AuthResponse.model_rebuild()


# ──────────────────────────────────────────────
# Dependencia de autenticación
# ──────────────────────────────────────────────

security = HTTPBearer(auto_error=False)


async def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(security),
) -> dict | None:
    """Extrae el usuario del token JWT. Retorna None si no está autenticado."""
    if credentials is None:
        return None
    payload = decode_token(credentials.credentials)
    if payload is None:
        return None
    db = get_database()
    user = db.get_user_by_id(int(payload["sub"]))
    return user


async def require_auth(
    credentials: HTTPAuthorizationCredentials | None = Depends(security),
) -> dict:
    """Requiere autenticación. Lanza 401 si no está autenticado."""
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token de autenticación requerido",
            headers={"WWW-Authenticate": "Bearer"},
        )
    payload = decode_token(credentials.credentials)
    if payload is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token inválido o expirado",
            headers={"WWW-Authenticate": "Bearer"},
        )
    db = get_database()
    user = db.get_user_by_id(int(payload["sub"]))
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Usuario no encontrado",
        )
    return user


# ──────────────────────────────────────────────
# Router de autenticación
# ──────────────────────────────────────────────

router = APIRouter(prefix="/api/auth", tags=["Autenticación"])


@router.post("/register")
async def register(req: RegisterRequest, request: Request):
    """Registra un nuevo usuario."""
    db = get_database()

    # Verificar si ya existe
    if db.get_user_by_username(req.username):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="El nombre de usuario ya está registrado",
        )
    if db.get_user_by_email(req.email):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="El email ya está registrado",
        )

    # Crear usuario
    hashed = hash_password(req.password)
    user = db.create_user(
        username=req.username,
        email=req.email,
        password_hash=hashed,
        full_name=req.full_name,
    )

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Error al crear el usuario",
        )

    # Generar token
    token = create_token(user["id"], user["username"], user["role"])
    db.update_last_login(user["id"])

    # Log de auditoría
    client_ip = request.client.host if request.client else ""
    db.add_audit_log("REGISTER", f"Nuevo usuario: {user['username']}", user["id"], client_ip)

    return {
        "token": token,
        "token_type": "bearer",
        "user": {
            "id": user["id"],
            "username": user["username"],
            "email": user["email"],
            "full_name": user["full_name"],
            "role": user["role"],
        },
    }


@router.post("/login")
async def login(req: LoginRequest, request: Request):
    """Inicia sesión y retorna un token JWT."""
    db = get_database()
    user = db.get_user_by_username(req.username)

    if user is None or not verify_password(req.password, user["password_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Credenciales inválidas",
        )

    if not user.get("is_active", 1):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cuenta desactivada. Contacte al administrador.",
        )

    token = create_token(user["id"], user["username"], user["role"])
    db.update_last_login(user["id"])

    client_ip = request.client.host if request.client else ""
    db.add_audit_log("LOGIN", f"Login: {user['username']}", user["id"], client_ip)

    return {
        "token": token,
        "token_type": "bearer",
        "user": {
            "id": user["id"],
            "username": user["username"],
            "email": user["email"],
            "full_name": user["full_name"],
            "role": user["role"],
        },
    }


@router.get("/me")
async def get_me(user: dict = Depends(require_auth)):
    """Retorna el perfil del usuario autenticado."""
    return {
        "id": user["id"],
        "username": user["username"],
        "email": user["email"],
        "full_name": user["full_name"],
        "role": user["role"],
        "is_active": user["is_active"],
        "created_at": user["created_at"],
        "last_login": user["last_login"],
    }
