from sqlalchemy import select, update, func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DBSession
from .models import User, ApiKey, KeyUsage, AuditLog, NotificationQueue, ProviderKey
from .database import AsyncSessionLocal
import uuid, hashlib, datetime


# --- Users ---

async def get_user(db: DBSession, telegram_id: int | None = None) -> User | None:
    result = await db.execute(select(User).where(User.telegram_id == telegram_id))
    return result.scalar_one_or_none()


async def create_user(db: DBSession, nickname: str, telegram_id: int | None = None) -> User:
    user = User(nickname=nickname, telegram_id=telegram_id)
    db.add(user)
    await db.commit()
    await db.refresh(user)
    return user


# --- API Keys ---

async def create_api_key(
    db: DBSession,
    *,
    user_id: uuid.UUID,
    limit_type: str = "unlimited",
    token_limit: int | None = None,
    days_valid: int | None = None,
    models_allowed: str | None = None,
) -> tuple[ApiKey, str]:
    """Создать ключ для пользователя. Возвращает (ApiKey, full_key)."""
    full_key = f"tm_live_{uuid.uuid4().hex[:24]}"
    key_hash = hashlib.sha256(full_key.encode()).hexdigest()

    expires_at = None
    if days_valid is not None:
        expires_at = datetime.datetime.utcnow() + datetime.timedelta(days=days_valid)

    key = ApiKey(
        user_id=user_id,
        key_prefix=full_key[:16],
        key_hash=key_hash,
        limit_type=limit_type,
        token_limit=token_limit if limit_type == "token_budget" else None,
        expires_at=expires_at,
        status="active",
        models_allowed=models_allowed,
    )

    db.add(key)
    await db.commit()
    await db.refresh(key)

    # Логируем действие
    await db.execute(
        AuditLog.__table__.insert().values(
            actor="admin",
            action="key_created",
            target_key_id=key.id,
        )
    )
    await db.commit()

    return key, full_key


async def get_api_key_by_hash(db: DBSession, key_hash: str) -> ApiKey | None:
    result = await db.execute(select(ApiKey).where(ApiKey.key_hash == key_hash))
    return result.scalar_one_or_none()


async def get_active_key_for_user(db: DBSession, user_id: uuid.UUID) -> ApiKey | None:
    result = await db.execute(
        select(ApiKey).where(
            ApiKey.user_id == user_id,
            ApiKey.status == "active",
            (ApiKey.expires_at is None) | (ApiKey.expires_at > datetime.datetime.utcnow()),
        )
    )
    return result.scalar_one_or_none()


async def revoke_key(db: DBSession, key_id: uuid.UUID, actor: str = "admin") -> bool:
    await db.execute(
        update(ApiKey).where(ApiKey.id == key_id).values(status="revoked")
    )
    await db.commit()
    await db.execute(
        AuditLog.__table__.insert().values(
            actor=actor,
            action="key_revoked",
            target_key_id=key_id,
        )
    )
    await db.commit()
    return True


async def extend_key(db: DBSession, key_id: uuid.UUID, days: int, actor: str = "admin") -> ApiKey | None:
    await db.execute(
        update(ApiKey).where(ApiKey.id == key_id).values(
            expires_at=datetime.datetime.utcnow() + datetime.timedelta(days=days),
            last_used_at=datetime.datetime.utcnow(),
        )
    )
    await db.commit()
    await db.execute(
        AuditLog.__table__.insert().values(
            actor=actor,
            action="key_extended",
            target_key_id=key_id,
        )
    )
    await db.commit()
    return await get_api_key_by_hash(db, (await get_api_key_hash(db, key_id)))


# --- Key Usage ---

async def record_usage(
    db: DBSession,
    *,
    key_id: uuid.UUID,
    user_id: uuid.UUID,
    model: str,
    input_tokens: int = 0,
    output_tokens: int = 0,
) -> KeyUsage:
    total = input_tokens + output_tokens
    usage = KeyUsage(
        key_id=key_id,
        user_id=user_id,
        model=model,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        total_tokens=total,
    )
    db.add(usage)

    # Обновляем счетчики
    await db.execute(
        update(ApiKey)
        .where(ApiKey.id == key_id)
        .values(
            tokens_used=ApiKey.tokens_used + total,
            last_used_at=datetime.datetime.utcnow(),
        )
    )
    await db.commit()

    # Проверяем лимит токенов
    key_result = await db.execute(select(ApiKey).where(ApiKey.id == key_id))
    key = key_result.scalar_one_or_none()

    if key and key.limit_type == "token_budget" and key.token_limit is not None:
        if key.tokens_used >= key.token_limit:
            await db.execute(
                update(ApiKey).where(ApiKey.id == key_id).values(status="token_exhausted")
            )
            await db.commit()
            await db.execute(
                NotificationQueue.__table__.insert().values(
                    key_id=key_id,
                    user_id=user_id,
                    type="tokens_exhausted",
                )
            )
            await db.commit()

    # Проверяем срок
    if key and key.expires_at and datetime.datetime.utcnow() >= key.expires_at and key.status != "expired":
        await db.execute(
            update(ApiKey).where(ApiKey.id == key_id).values(status="expired")
        )
        await db.commit()
        await db.execute(
            NotificationQueue.__table__.insert().values(
                key_id=key_id,
                user_id=user_id,
                type="expiring_2d",
            )
        )
        await db.commit()

    return usage


# --- Notifications ---

async def add_notification(
    db: DBSession,
    *,
    key_id: uuid.UUID,
    user_id: uuid.UUID,
    notif_type: str,
) -> NotificationQueue:
    notif = NotificationQueue(key_id=key_id, user_id=user_id, type=notif_type)
    db.add(notif)
    await db.commit()
    return notif


async def get_pending_notifications(db: DBSession) -> list[NotificationQueue]:
    result = await db.execute(select(NotificationQueue).where(NotificationQueue.sent == False))
    return result.scalars().all()


async def mark_notification_sent(db: DBSession, notif_id: uuid.UUID) -> None:
    await db.execute(
        update(NotificationQueue).where(NotificationQueue.id == notif_id).values(sent=True)
    )
    await db.commit()


# --- Provider Keys (задел) ---

async def upsert_provider_key(
    db: DBSession,
    *,
    provider: str,
    key_type: str,
    key_hash: str,
    status: str = "active",
    token_limit: int | None = None,
) -> ProviderKey:
    result = await db.execute(
        select(ProviderKey).where(ProviderKey.provider == provider, ProviderKey.key_hash == key_hash)
    )
    row = result.scalar_one_or_none()
    if row:
        await db.execute(
            update(ProviderKey).where(ProviderKey.id == row.id).values(status=status)
        )
        await db.commit()
        return row
    else:
        pk = ProviderKey(
            provider=provider,
            key_type=key_type,
            key_hash=key_hash,
            status=status,
            token_limit=token_limit,
        )
        db.add(pk)
        await db.commit()
        await db.refresh(pk)
        return pk
