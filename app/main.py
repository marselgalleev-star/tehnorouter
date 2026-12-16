import os
import httpx
import hashlib
import datetime
from typing import Optional
from fastapi import FastAPI, HTTPException, Depends, Header, Request, Form
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
import uvicorn
from sqlalchemy.ext.asyncio import AsyncSession

from .database import engine, Base, AsyncSessionLocal
from .models import User, ApiKey, KeyUsage, AuditLog, NotificationQueue, ProviderKey
from .crud import create_api_key, get_user, create_user, get_api_key_by_hash, get_active_key_for_user, revoke_key, extend_key, record_usage, add_notification, get_pending_notifications, mark_notification_sent, upsert_provider_key
from fastapi import Request

# Create tables on startup
async def init_db():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

app = FastAPI(title="ТехноРоутер", version="0.1.0")

# Initialize DB on startup
@app.on_event("startup")
async def on_startup():
    await init_db()

# Mount static files and templates
app.mount("/static", StaticFiles(directory="app/static"), name="static")
templates = Jinja2Templates(directory="app/templates")


# --- Dependency: DB session ---

async def get_db_session() -> AsyncSession:
    async with AsyncSessionLocal() as session:
        yield session


# --- Роуты для пользователей (OpenAI-совместимый API) ---

@app.post("/v1/chat/completions")
async def chat_completions(request: Request, authorization: str = Header(None)):
    """Проксировать запрос в Free-LLM Router с учётом ключа."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Некорректный токен аутентификации")
    
    key_token = authorization.split(" ", 1)[1]
    
    # Ищем ключ по хэшу
    async with AsyncSessionLocal() as db:
        key = await get_api_key_by_hash(db, key_token)
        if not key:
            raise HTTPException(status_code=401, detail="Ключ не найден или неверный")
        
        # Проверяем статус ключа
        if key.status != "active":
            raise HTTPException(status_code=403, detail=f"Ключ заблокирован: {key.status}")
        
        # Проверяем срок действия
        if key.expires_at and datetime.datetime.utcnow() >= key.expires_at:
            await revoke_key(db, key.id, actor="system")
            raise HTTPException(status_code=403, detail="Срок действия ключа истёк")
        
        # Отмечаемlast_used_at
        await db.execute(
            update(ApiKey).where(ApiKey.id == key.id).values(last_used_at=datetime.datetime.utcnow())
        )
        await db.commit()
        
        # Проксируем запрос в Free-LLM Router
        router_url = os.getenv("ROUTER_BASE_URL", "http://127.0.0.1:4000/v1")
        async with httpx.AsyncClient(timeout=60) as client:
            # Пересылаем запрос, сохраняя оригинальные заголовки
            headers = dict(request.headers)
            headers.pop("host", None)
            headers.pop("content-length", None)
            
            body = await request.body()
            resp = await client.post(
                router_url + request.url.path,
                content=body,
                headers=headers,
                timeout=120.0
            )
            
            return JSONResponse(
                content=resp.json(),
                status_code=resp.status_code,
                headers=dict(resp.headers)
            )


@app.get("/v1/models")
async def list_models(authorization: str = Header(None)):
    """Вернуть список доступных моделей (прокси из Free-LLM Router)."""
    router_url = os.getenv("ROUTER_BASE_URL", "http://127.0.0.1:4000/v1")
    async with httpx.AsyncClient(timeout=10) as client:
        resp = await client.get(
            router_url + "/models",
            headers={"Authorization": f"Bearer {os.getenv('ROUTER_API_KEY', 'test')}"}
        )
        return resp.json()


# --- Админ API ---

@app.get("/admin")
async def admin_dashboard(request: Request):
    """Дашборд админа."""
    return templates.TemplateResponse("dashboard.html", {"request": request})


@app.post("/admin/keys")
async def admin_create_key(
    request: Request,
    db: AsyncSession = Depends(get_db_session),
    nickname: str = Form(...),
    source: str = Form(default="play-rock.ru"),
    limit_type: str = Form(default="unlimited"),
    token_limit: int = Form(default=0),
    days_valid: int = Form(default=7),
    models_allowed: str = Form(default=""),
):
    """Создать ключ."""
    # Находим или создаём пользователя
    user = await get_user(db, telegram_id=None)
    if not user:
        user = await create_user(db, nickname=nickname, telegram_id=None)
    
    key, full_key = await create_api_key(
        db,
        user_id=user.id,
        limit_type=limit_type,
        token_limit=token_limit if limit_type == "token_budget" else None,
        days_valid=days_valid,
        models_allowed=models_allowed or None,
    )
    
    onboarding_url = "/onboarding/opencode"
    
    return {
        "key": full_key,
        "key_prefix": key.key_prefix,
        "expires_at": key.expires_at,
        "limit_type": key.limit_type,
        "token_limit": key.token_limit,
        "onboarding_url": onboarding_url,
        "models_allowed": key.models_allowed
    }


@app.get("/admin/keys")
async def admin_list_keys(
    db: AsyncSession = Depends(get_db_session),
    status_filter: Optional[str] = None,
):
    """Список всех ключей."""
    from .models import ApiKey as ApiKeyModel
    from sqlalchemy import select
    query = select(ApiKeyModel)
    if status_filter:
        query = query.where(ApiKeyModel.status == status_filter)
    result = await db.execute(query.order_by(ApiKeyModel.created_at.desc()))
    keys = result.scalars().all()
    
    keys_data = []
    for k in keys:
        keys_data.append({
            "id": str(k.id),
            "key_prefix": k.key_prefix,
            "nickname": k.user.nickname if k.user else "",
            "source": k.user.source if k.user else "",
            "limit_type": k.limit_type,
            "token_limit": k.token_limit,
            "tokens_used": k.tokens_used,
            "expires_at": str(k.expires_at) if k.expires_at else "",
            "status": k.status,
            "created_at": k.created_at,
            "last_used_at": k.last_used_at,
        })
    return {"keys": keys_data}


# --- Запуск ---
if __name__ == "__main__":
    uvicorn.run("app.main:app", host="0.0.0.0", port=int(os.getenv("PORT", "8001")), reload=True)
