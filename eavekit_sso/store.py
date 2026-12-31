import hashlib
import time
import uuid

from sqlalchemy import JSON, BigInteger, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def now_ms() -> int:
    return int(time.time() * 1000)


def new_id() -> str:
    return uuid.uuid4().hex


def digest(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


class Base(DeclarativeBase):
    type_annotation_map = {int: BigInteger}


class SsoKey(Base):
    """签名用的钥匙，加密。最新的一把用来签，换下来的再公布一天"""
    __tablename__ = "sso_keys"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    sealed: Mapped[str] = mapped_column(Text)
    created: Mapped[int] = mapped_column(default=now_ms)
    retired: Mapped[int | None]


class SsoUsed(Base):
    """每个程序最近一次登录成功是什么时候"""
    __tablename__ = "sso_used"
    app: Mapped[str] = mapped_column(String(40), primary_key=True)
    at: Mapped[int]


class SsoCode(Base):
    """发出去还没用的授权码，只存指纹，60 秒有效，用一次就删"""
    __tablename__ = "sso_codes"
    hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    app: Mapped[str] = mapped_column(String(40))
    session: Mapped[str] = mapped_column(String(32))  # 是在哪次登录里发的，那次退出了就作废
    user_id: Mapped[int | None]  # 发给谁的。旧版本发的没有，一律作废
    asked: Mapped[dict] = mapped_column(JSON)  # 回跳地址、范围、nonce、PKCE、登录时间和方式
    until: Mapped[int]
