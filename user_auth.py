import hashlib
import hmac
import re
import secrets
import time
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Header, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, select
from sqlalchemy.orm import Mapped, Session, mapped_column


TOKEN_TTL_SECONDS = 30 * 24 * 60 * 60
PASSWORD_ITERATIONS = 310_000
EMAIL_RE = re.compile(r"^[^\\s@]{1,64}@[^\\s@]{1,255}\\.[^\\s@]{2,63}$")


class RegisterInput(BaseModel):
    email: str = Field(min_length=6, max_length=320)
    password: str = Field(min_length=10, max_length=128)


class LoginInput(BaseModel):
    email: str = Field(min_length=6, max_length=320)
    password: str = Field(min_length=1, max_length=128)


def _normal_email(value: str) -> str:
    email = value.strip().lower()
    if not EMAIL_RE.fullmatch(email):
        raise HTTPException(status_code=422, detail="Informe um endereço de e-mail válido.")
    return email


def _password_hash(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS)
    return f"pbkdf2_sha256:{PASSWORD_ITERATIONS}:{salt.hex()}:{derived.hex()}"


def _verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, iterations, salt_hex, expected_hex = encoded.split(":", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iterations)
        ).hex()
        return hmac.compare_digest(actual, expected_hex)
    except (ValueError, TypeError):
        return False


def register_user_auth(app, Base, engine, get_db):
    class AccountUser(Base):
        __tablename__ = "account_users"
        id: Mapped[int] = mapped_column(Integer, primary_key=True)
        email: Mapped[str] = mapped_column(String(320), unique=True, index=True, nullable=False)
        password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
        active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
        created_at: Mapped[datetime] = mapped_column(
            DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
        )

    class AccountSession(Base):
        __tablename__ = "account_sessions"
        id: Mapped[int] = mapped_column(Integer, primary_key=True)
        user_id: Mapped[int] = mapped_column(ForeignKey("account_users.id", ondelete="CASCADE"), index=True)
        token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
        expires_at: Mapped[float] = mapped_column(Float, nullable=False)
        revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
        created_at: Mapped[datetime] = mapped_column(
            DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
        )

    Base.metadata.create_all(bind=engine)
    router = APIRouter(prefix="/v1/auth", tags=["Account Authentication"])

    def issue_session(db: Session, user: AccountUser):
        raw_token = "mbx_" + secrets.token_urlsafe(40)
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        expires_at = time.time() + TOKEN_TTL_SECONDS
        db.add(AccountSession(user_id=user.id, token_hash=token_hash, expires_at=expires_at))
        db.commit()
        return {
            "access_token": raw_token,
            "token_type": "Bearer",
            "expires_in": TOKEN_TTL_SECONDS,
            "user": {"id": user.id, "email": user.email},
        }

    def current_user(
        authorization: str | None = Header(default=None),
        db: Session = Depends(get_db),
    ):
        scheme, _, raw_token = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not raw_token.startswith("mbx_"):
            raise HTTPException(status_code=401, detail="Sessão ausente ou inválida.")
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        record = db.scalar(
            select(AccountSession).where(
                AccountSession.token_hash == token_hash,
                AccountSession.revoked.is_(False),
                AccountSession.expires_at > time.time(),
            )
        )
        if record is None:
            raise HTTPException(status_code=401, detail="Sessão expirada ou revogada. Entre novamente.")
        user = db.get(AccountUser, record.user_id)
        if user is None or not user.active:
            raise HTTPException(status_code=401, detail="Conta indisponível.")
        return user

    @router.post("/register", status_code=status.HTTP_201_CREATED)
    def register(data: RegisterInput, db: Session = Depends(get_db)):
        email = _normal_email(data.email)
        if db.scalar(select(AccountUser).where(AccountUser.email == email)):
            raise HTTPException(status_code=409, detail="Já existe uma conta com este e-mail.")
        user = AccountUser(email=email, password_hash=_password_hash(data.password))
        db.add(user)
        try:
            db.commit()
        except Exception:
            db.rollback()
            if db.scalar(select(AccountUser).where(AccountUser.email == email)):
                raise HTTPException(status_code=409, detail="Já existe uma conta com este e-mail.")
            raise HTTPException(status_code=503, detail="Não foi possível criar a conta agora.")
        db.refresh(user)
        return issue_session(db, user)

    @router.post("/login")
    def login(data: LoginInput, db: Session = Depends(get_db)):
        email = _normal_email(data.email)
        user = db.scalar(select(AccountUser).where(AccountUser.email == email))
        if user is None or not user.active or not _verify_password(data.password, user.password_hash):
            raise HTTPException(status_code=401, detail="E-mail ou senha incorretos.")
        return issue_session(db, user)

    @router.get("/me")
    def me(user: AccountUser = Depends(current_user)):
        return {"id": user.id, "email": user.email, "active": user.active}

    @router.post("/logout")
    def logout(
        authorization: str | None = Header(default=None),
        db: Session = Depends(get_db),
        user: AccountUser = Depends(current_user),
    ):
        raw_token = (authorization or "").partition(" ")[2]
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        record = db.scalar(select(AccountSession).where(AccountSession.token_hash == token_hash))
        if record is not None:
            record.revoked = True
            db.commit()
        return {"ok": True, "message": "Sessão encerrada."}

    app.include_router(router)
