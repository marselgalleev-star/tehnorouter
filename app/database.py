import os
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import DeclarativeBase

# .env DATABASE_URL может быть: sqlite+aiosqlite:///./data/router.db
#              или postgresql+asyncpg://user:pass@host:5432/db
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite+aiosqlite:///./data/router.db")

engine = create_async_engine(
    DATABASE_URL,
    echo=False,
    future=True,
    # SQLite: отключаем WAL mode путём создания базы с автомаctic режимом
    # Для PostgreSQL default настройки подходят
)

# Фабрика сессий
AsyncSessionLocal = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


# Базовый класс для моделей
class Base(DeclarativeBase):
    pass