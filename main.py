import hashlib
import os
import secrets
from datetime import datetime, timezone
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import Boolean, DateTime, ForeignKey, String, Text, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship, sessionmaker

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./api_hub.db")
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql+psycopg://", 1)
elif DATABASE_URL.startswith("postgresql://") and "+psycopg" not in DATABASE_URL:
    DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+psycopg://", 1)

engine_options = {"pool_pre_ping": True}
if DATABASE_URL.startswith("sqlite"):
    engine_options["connect_args"] = {"check_same_thread": False}
engine = create_engine(DATABASE_URL, **engine_options)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)

class Base(DeclarativeBase):
    pass

class Project(Base):
    __tablename__ = "projects"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100), unique=True, index=True)
    slug: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    description: Mapped[str] = mapped_column(Text, default="")
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    apis: Mapped[list["ApiDefinition"]] = relationship(back_populates="project", cascade="all, delete-orphan")
    keys: Mapped[list["ApiKey"]] = relationship(back_populates="project", cascade="all, delete-orphan")

class ApiDefinition(Base):
    __tablename__ = "api_definitions"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(120))
    method: Mapped[str] = mapped_column(String(10))
    path: Mapped[str] = mapped_column(String(240))
    description: Mapped[str] = mapped_column(Text, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    project: Mapped[Project] = relationship(back_populates="apis")

class ApiKey(Base):
    __tablename__ = "api_keys"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    label: Mapped[str] = mapped_column(String(100))
    key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    project: Mapped[Project] = relationship(back_populates="keys")

Base.metadata.create_all(bind=engine)
app = FastAPI(title="API HUB", version="1.2.0", description="Plataforma central para registrar e administrar APIs de múltiplos projetos.")

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def require_admin(x_admin_token: Optional[str] = Header(default=None)):
    expected = os.getenv("API_HUB_ADMIN_TOKEN")
    if not expected:
        raise HTTPException(status_code=503, detail="Configure API_HUB_ADMIN_TOKEN no ambiente antes de usar a administração.")
    if not x_admin_token or not secrets.compare_digest(x_admin_token, expected):
        raise HTTPException(status_code=401, detail="Token administrativo inválido.")

from google_oauth import register_google_oauth
register_google_oauth(app, Base, engine, get_db, require_admin)
from user_auth import register_user_auth
register_user_auth(app, Base, engine, get_db)

class ProjectIn(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    slug: str = Field(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$", max_length=120)
    description: str = Field(default="", max_length=4000)

class ProjectUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=100)
    description: Optional[str] = Field(default=None, max_length=4000)
    active: Optional[bool] = None

class ApiIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    method: str = Field(pattern=r"^(GET|POST|PUT|PATCH|DELETE)$")
    path: str = Field(pattern=r"^/")
    description: str = Field(default="", max_length=4000)

class KeyIn(BaseModel):
    label: str = Field(min_length=2, max_length=100)

def project_or_404(db: Session, project_id: int) -> Project:
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Projeto não encontrado.")
    return project

@app.get("/")
def root():
    return {"name": "API HUB", "version": app.version, "docs": "/docs", "health": "/health"}

@app.get("/health")
def health():
    return {"status": "ok", "service": "api-hub"}

@app.get("/v1/projects")
def list_projects(db: Session = Depends(get_db), _: None = Depends(require_admin)):
    rows = db.scalars(select(Project).order_by(Project.id.desc())).all()
    return [{"id": p.id, "name": p.name, "slug": p.slug, "description": p.description, "active": p.active, "created_at": p.created_at} for p in rows]

@app.post("/v1/projects", status_code=status.HTTP_201_CREATED)
def create_project(data: ProjectIn, db: Session = Depends(get_db), _: None = Depends(require_admin)):
    if db.scalar(select(Project).where((Project.slug == data.slug) | (Project.name == data.name))):
        raise HTTPException(status_code=409, detail="Já existe um projeto com esse nome ou identificador.")
    project = Project(**data.model_dump())
    db.add(project)
    db.commit()
    db.refresh(project)
    return {"id": project.id, "name": project.name, "slug": project.slug, "active": project.active}

@app.patch("/v1/projects/{project_id}")
def update_project(project_id: int, data: ProjectUpdate, db: Session = Depends(get_db), _: None = Depends(require_admin)):
    project = project_or_404(db, project_id)
    for field, value in data.model_dump(exclude_unset=True).items():
        setattr(project, field, value)
    db.commit()
    db.refresh(project)
    return {"id": project.id, "name": project.name, "slug": project.slug, "description": project.description, "active": project.active}

@app.delete("/v1/projects/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_project(project_id: int, db: Session = Depends(get_db), _: None = Depends(require_admin)):
    project = project_or_404(db, project_id)
    db.delete(project)
    db.commit()
    return None

@app.get("/v1/projects/{project_id}/apis")
def list_apis(project_id: int, db: Session = Depends(get_db), _: None = Depends(require_admin)):
    project_or_404(db, project_id)
    rows = db.scalars(select(ApiDefinition).where(ApiDefinition.project_id == project_id).order_by(ApiDefinition.id.desc())).all()
    return [{"id": a.id, "name": a.name, "method": a.method, "path": a.path, "description": a.description, "enabled": a.enabled} for a in rows]

@app.post("/v1/projects/{project_id}/apis", status_code=status.HTTP_201_CREATED)
def create_api(project_id: int, data: ApiIn, db: Session = Depends(get_db), _: None = Depends(require_admin)):
    project_or_404(db, project_id)
    api = ApiDefinition(project_id=project_id, **data.model_dump())
    db.add(api)
    db.commit()
    db.refresh(api)
    return {"id": api.id, "project_id": api.project_id, "name": api.name, "method": api.method, "path": api.path, "enabled": api.enabled}

@app.delete("/v1/apis/{api_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_api(api_id: int, db: Session = Depends(get_db), _: None = Depends(require_admin)):
    api = db.get(ApiDefinition, api_id)
    if not api:
        raise HTTPException(status_code=404, detail="API não encontrada.")
    db.delete(api)
    db.commit()
    return None

@app.post("/v1/projects/{project_id}/keys", status_code=status.HTTP_201_CREATED)
def create_api_key(project_id: int, data: KeyIn, db: Session = Depends(get_db), _: None = Depends(require_admin)):
    project_or_404(db, project_id)
    raw_key = "ah_" + secrets.token_urlsafe(32)
    record = ApiKey(project_id=project_id, label=data.label, key_hash=hashlib.sha256(raw_key.encode()).hexdigest())
    db.add(record)
    db.commit()
    db.refresh(record)
    return {"id": record.id, "project_id": project_id, "label": record.label, "api_key": raw_key, "warning": "Copie agora: a chave completa não será exibida novamente."}

@app.get("/v1/projects/{project_id}/keys")
def list_api_keys(project_id: int, db: Session = Depends(get_db), _: None = Depends(require_admin)):
    project_or_404(db, project_id)
    rows = db.scalars(select(ApiKey).where(ApiKey.project_id == project_id).order_by(ApiKey.id.desc())).all()
    return [{"id": k.id, "label": k.label, "active": k.active, "created_at": k.created_at} for k in rows]

@app.patch("/v1/keys/{key_id}/revoke")
def revoke_api_key(key_id: int, db: Session = Depends(get_db), _: None = Depends(require_admin)):
    key = db.get(ApiKey, key_id)
    if not key:
        raise HTTPException(status_code=404, detail="Chave não encontrada.")
    key.active = False
    db.commit()
    return {"id": key.id, "active": False}
