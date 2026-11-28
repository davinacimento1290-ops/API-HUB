import base64
import hashlib
import json
import os
import re
import secrets
import time
from datetime import datetime, timezone

import httpx
from cryptography.fernet import Fernet, InvalidToken
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import RedirectResponse
from sqlalchemy import DateTime, Integer, String, Text, select
from sqlalchemy.orm import Mapped, Session, mapped_column


GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_REVOKE_URL = "https://oauth2.googleapis.com/revoke"
GOOGLE_USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"
GOOGLE_SCOPES = ["openid", "email", "profile", "https://www.googleapis.com/auth/youtube.readonly"]


def register_google_oauth(app, Base, engine, get_db, require_admin):
    class GoogleOAuthState(Base):
        __tablename__ = "google_oauth_states"
        state_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
        code_verifier: Mapped[str] = mapped_column(String(128), nullable=False)
        expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    class GoogleAccount(Base):
        __tablename__ = "google_accounts"
        id: Mapped[int] = mapped_column(Integer, primary_key=True)
        email: Mapped[str] = mapped_column(String(320), nullable=False)
        subject: Mapped[str] = mapped_column(String(255), nullable=False)
        encrypted_token: Mapped[str] = mapped_column(Text, nullable=False)
        connected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
        updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    router = APIRouter(prefix="/v1/google", tags=["Google OAuth"])

    def config():
        client_id = os.getenv("GOOGLE_CLIENT_ID")
        client_secret = os.getenv("GOOGLE_CLIENT_SECRET")
        redirect_uri = os.getenv("GOOGLE_REDIRECT_URI")
        if not all([client_id, client_secret, redirect_uri]):
            raise HTTPException(status_code=503, detail="Configure GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET e GOOGLE_REDIRECT_URI no ambiente.")
        return client_id, client_secret, redirect_uri

    def cipher():
        key = os.getenv("TOKEN_ENCRYPTION_KEY")
        if not key:
            raise HTTPException(status_code=503, detail="Configure TOKEN_ENCRYPTION_KEY no ambiente.")
        try:
            return Fernet(key.encode("ascii"))
        except (ValueError, TypeError):
            raise HTTPException(status_code=503, detail="TOKEN_ENCRYPTION_KEY inválida. Gere uma chave Fernet de 32 bytes.")
    
    def decode_token(account):
        try:
            return json.loads(cipher().decrypt(account.encrypted_token.encode()).decode())
        except (InvalidToken, ValueError, json.JSONDecodeError):
            raise HTTPException(status_code=500, detail="Não foi possível decifrar a autorização Google armazenada.")

    def save_token(db, email, subject, token):
        now = datetime.now(timezone.utc)
        encrypted = cipher().encrypt(json.dumps(token).encode()).decode()
        account = db.get(GoogleAccount, 1)
        if account is None:
            account = GoogleAccount(id=1, email=email, subject=subject, encrypted_token=encrypted, connected_at=now, updated_at=now)
            db.add(account)
        else:
            account.email = email
            account.subject = subject
            account.encrypted_token = encrypted
            account.updated_at = now
        db.commit()

    def fresh_token(db, account):
        token = decode_token(account)
        if float(token.get("expires_at", 0)) > time.time() + 60:
            return token
        refresh_token = token.get("refresh_token")
        if not refresh_token:
            raise HTTPException(status_code=409, detail="A autorização expirou. Desconecte e conecte novamente a conta Google.")
        client_id, client_secret, _ = config()
        try:
            response = httpx.post(GOOGLE_TOKEN_URL, data={
                "client_id": client_id,
                "client_secret": client_secret,
                "refresh_token": refresh_token,
                "grant_type": "refresh_token",
            }, timeout=20)
            response.raise_for_status()
            refreshed = response.json()
        except (httpx.HTTPError, ValueError):
            raise HTTPException(status_code=502, detail="O Google não conseguiu renovar a autorização.")
        token.update(refreshed)
        token["refresh_token"] = refresh_token
        token["expires_at"] = time.time() + int(refreshed.get("expires_in", 3600))
        save_token(db, account.email, account.subject, token)
        return token

    @router.post("/connect")
    def connect(db: Session = Depends(get_db), _: None = Depends(require_admin)):
        client_id, _, redirect_uri = config()
        verifier = secrets.token_urlsafe(64)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        raw_state = secrets.token_urlsafe(48)
        state_hash = hashlib.sha256(raw_state.encode()).hexdigest()
        now = datetime.now(timezone.utc)
        db.add(GoogleOAuthState(state_hash=state_hash, code_verifier=verifier,
                                expires_at=datetime.fromtimestamp(time.time() + 600, timezone.utc)))
        db.commit()
        params = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": " ".join(GOOGLE_SCOPES),
            "access_type": "offline",
            "prompt": "consent",
            "include_granted_scopes": "true",
            "state": raw_state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        return {"authorization_url": str(httpx.URL(GOOGLE_AUTH_URL).copy_merge_params(params)),
                "expires_in": 600, "note": "Abra o endereço e autorize a conta Google. Não compartilhe códigos ou tokens."}

    @router.get("/callback")
    def callback(code: str | None = None, state: str | None = None, error: str | None = None,
                 db: Session = Depends(get_db)):
        if error:
            raise HTTPException(status_code=400, detail="A autorização Google foi cancelada ou recusada.")
        if not code or not state:
            raise HTTPException(status_code=400, detail="Resposta OAuth incompleta.")
        state_hash = hashlib.sha256(state.encode()).hexdigest()
        record = db.get(GoogleOAuthState, state_hash)
        if not record or record.expires_at.replace(tzinfo=timezone.utc) < datetime.now(timezone.utc):
            if record:
                db.delete(record)
                db.commit()
            raise HTTPException(status_code=400, detail="Estado OAuth inválido, expirado ou já utilizado.")
        verifier = record.code_verifier
        db.delete(record)
        db.commit()
        client_id, client_secret, redirect_uri = config()
        try:
            token_response = httpx.post(GOOGLE_TOKEN_URL, data={
                "code": code, "client_id": client_id, "client_secret": client_secret,
                "redirect_uri": redirect_uri, "grant_type": "authorization_code",
                "code_verifier": verifier,
            }, timeout=20)
            token_response.raise_for_status()
            token = token_response.json()
            user_response = httpx.get(GOOGLE_USERINFO_URL,
                                      headers={"Authorization": "Bearer " + token["access_token"]}, timeout=20)
            user_response.raise_for_status()
            user = user_response.json()
            if not user.get("sub") or not user.get("email") or not user.get("email_verified"):
                raise ValueError("Google account identity not verified")
        except (httpx.HTTPError, KeyError, ValueError):
            raise HTTPException(status_code=502, detail="Não foi possível concluir a autorização com o Google.")
        token["expires_at"] = time.time() + int(token.get("expires_in", 3600))
        try:
            save_token(db, user["email"], user["sub"], token)
        except HTTPException:
            raise
        return {"status": "connected", "email": user["email"],
                "scopes": token.get("scope", ""), "message": "Conta Google conectada. Nenhum token é exibido."}

    @router.get("/youtube/video")
    def youtube_video(url: str = Query(..., min_length=8, max_length=2048),
                      db: Session = Depends(get_db), _: None = Depends(require_admin)):
        """Consulta metadados públicos de um vídeo; não baixa nem entrega o arquivo de mídia."""
        from urllib.parse import urlparse, parse_qs

        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        video_id = None
        if host in {"youtu.be", "www.youtu.be"}:
            video_id = parsed.path.strip("/").split("/")[0]
        elif host in {"youtube.com", "www.youtube.com", "m.youtube.com", "music.youtube.com"}:
            parts = [part for part in parsed.path.split("/") if part]
            if parsed.path == "/watch":
                video_id = parse_qs(parsed.query).get("v", [None])[0]
            elif len(parts) >= 2 and parts[0] in {"shorts", "embed", "live"}:
                video_id = parts[1]
        if not video_id or not re.fullmatch(r"[A-Za-z0-9_-]{11}", video_id):
            raise HTTPException(status_code=422, detail="Informe um link válido de vídeo do YouTube.")

        account = db.get(GoogleAccount, 1)
        if account is None:
            raise HTTPException(status_code=404, detail="Nenhuma conta Google conectada.")
        token = fresh_token(db, account)
        access_token = token.get("access_token")
        if not access_token:
            raise HTTPException(status_code=409, detail="A autorização Google não possui um access token válido.")
        try:
            response = httpx.get(
                "https://www.googleapis.com/youtube/v3/videos",
                params={"part": "snippet,contentDetails,status", "id": video_id},
                headers={"Authorization": "Bearer " + access_token},
                timeout=20,
            )
        except httpx.HTTPError:
            raise HTTPException(status_code=502, detail="Não foi possível alcançar a YouTube Data API.")
        if response.status_code == 401:
            raise HTTPException(status_code=502, detail="O YouTube recusou o token. Renove a autorização Google.")
        if response.status_code == 403:
            raise HTTPException(status_code=502, detail="A YouTube Data API recusou a consulta. Verifique a API e a quota no Google Cloud.")
        if response.status_code != 200:
            raise HTTPException(status_code=502, detail="A YouTube Data API retornou uma resposta inesperada.")
        try:
            items = response.json().get("items", [])
            if not items:
                raise HTTPException(status_code=404, detail="Vídeo não encontrado ou indisponível para consulta.")
            item = items[0]
            snippet = item.get("snippet", {})
            return {
                "success": True,
                "video": {
                    "id": item.get("id"),
                    "title": snippet.get("title"),
                    "channel": snippet.get("channelTitle"),
                    "published_at": snippet.get("publishedAt"),
                    "description": snippet.get("description", "")[:500],
                    "thumbnail": (snippet.get("thumbnails", {}).get("high") or snippet.get("thumbnails", {}).get("default") or {}).get("url"),
                    "duration": item.get("contentDetails", {}).get("duration"),
                    "privacy_status": item.get("status", {}).get("privacyStatus"),
                    "watch_url": "https://www.youtube.com/watch?v=" + video_id,
                },
                "media_download": {
                    "available": False,
                    "reason": "A YouTube Data API fornece metadados, não o arquivo de vídeo. Use os recursos oficiais do YouTube para baixar conteúdo próprio ou autorizado."
                }
            }
        except (ValueError, AttributeError, TypeError):
            raise HTTPException(status_code=502, detail="A YouTube Data API retornou dados em formato inválido.")

    @router.get("/youtube/test")
    def youtube_test(db: Session = Depends(get_db), _: None = Depends(require_admin)):
        """Testa o acesso real à YouTube Data API usando a conta OAuth central."""
        account = db.get(GoogleAccount, 1)
        if account is None:
            raise HTTPException(status_code=404, detail="Nenhuma conta Google conectada.")

        token = fresh_token(db, account)
        access_token = token.get("access_token")
        if not access_token:
            raise HTTPException(status_code=409, detail="A autorização Google não possui um access token válido.")

        try:
            response = httpx.get(
                "https://www.googleapis.com/youtube/v3/channels",
                params={"part": "id,snippet", "mine": "true", "maxResults": 1},
                headers={"Authorization": "Bearer " + access_token},
                timeout=20,
            )
        except httpx.HTTPError:
            raise HTTPException(status_code=502, detail="Não foi possível alcançar a YouTube Data API.")

        if response.status_code == 401:
            raise HTTPException(status_code=502, detail="O YouTube recusou o token de acesso. Tente renovar a autorização Google.")
        if response.status_code == 403:
            reason = "forbidden"
            try:
                payload = response.json()
                errors = payload.get("error", {}).get("errors", [])
                if errors and isinstance(errors[0], dict):
                    reason = errors[0].get("reason") or reason
            except (ValueError, AttributeError):
                pass
            raise HTTPException(
                status_code=502,
                detail={
                    "message": "A YouTube Data API recusou a consulta. Verifique se a API está ativada no projeto Google Cloud e se a quota está disponível.",
                    "google_reason": reason,
                },
            )
        if response.status_code != 200:
            raise HTTPException(status_code=502, detail="A YouTube Data API retornou uma resposta inesperada.")

        try:
            payload = response.json()
            items = payload.get("items", [])
            if not items:
                return {
                    "success": True,
                    "youtube_api": "reachable",
                    "channel_found": False,
                    "message": "A API respondeu corretamente, mas a conta Google autorizada não possui um canal do YouTube associado.",
                }
            channel = items[0]
            snippet = channel.get("snippet", {})
            return {
                "success": True,
                "youtube_api": "reachable",
                "channel_found": True,
                "channel": {
                    "id": channel.get("id"),
                    "title": snippet.get("title"),
                },
                "message": "Consulta real à YouTube Data API concluída.",
            }
        except (ValueError, AttributeError, TypeError):
            raise HTTPException(status_code=502, detail="A YouTube Data API retornou dados em formato inválido.")

    @router.get("/status")
    def status(db: Session = Depends(get_db), _: None = Depends(require_admin)):
        account = db.get(GoogleAccount, 1)
        if account is None:
            return {"connected": False}
        return {"connected": True, "email": account.email, "connected_at": account.connected_at,
                "updated_at": account.updated_at, "scopes": GOOGLE_SCOPES}

    @router.post("/refresh")
    def refresh(db: Session = Depends(get_db), _: None = Depends(require_admin)):
        account = db.get(GoogleAccount, 1)
        if account is None:
            raise HTTPException(status_code=404, detail="Nenhuma conta Google conectada.")
        token = fresh_token(db, account)
        return {"connected": True, "email": account.email, "expires_in": max(0, int(token["expires_at"] - time.time()))}

    @router.delete("/disconnect")
    def disconnect(db: Session = Depends(get_db), _: None = Depends(require_admin)):
        account = db.get(GoogleAccount, 1)
        if account is None:
            return {"connected": False, "revoked": False}
        token = decode_token(account)
        access_token = token.get("refresh_token") or token.get("access_token")
        revoked = False
        if access_token:
            try:
                response = httpx.post(GOOGLE_REVOKE_URL, data={"token": access_token}, timeout=15)
                revoked = response.status_code in (200, 400)
            except httpx.HTTPError:
                revoked = False
        db.delete(account)
        db.commit()
        return {"connected": False, "revocation_requested": revoked,
                "message": "Credenciais locais removidas. Se o Google estiver indisponível, revogue o acesso também na sua Conta Google."}

    Base.metadata.create_all(bind=engine)
    app.include_router(router)
