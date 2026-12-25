"""登录中心：有哪些程序，签名钥匙，授权码。"""
import json
import logging
import re
import time
from urllib.parse import urlsplit

from joserfc.jwk import KeySet, RSAKey
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .oidc import ALG, App
from .store import SsoCode, SsoKey, SsoUsed, digest, new_id, now_ms

log = logging.getLogger("eavekit.sso")

CODE_MS, DAY = 60_000, 86_400_000
WAIT = 600  # 从那个程序过来以后，10 分钟内要登录好
PATH = "/v1/sso"


def _apps(text: str, local: bool) -> dict[str, App]:
    out = {}
    try:
        rows = json.loads(text or "[]")
    except ValueError:
        raise ValueError("sso_apps 不是 JSON") from None  # 原来的错误里会带着密钥
    if not isinstance(rows, list):
        raise ValueError("sso_apps 要写成一个列表")
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"id", "name", "secret", "back"}:
            raise ValueError("sso_apps 里每个程序都要写 id、name、secret、back 四样")
        many = row["back"] if isinstance(row["back"], list) else [row["back"]]
        if not all(isinstance(x, str) for x in (row["id"], row["name"], row["secret"], *many)):
            raise ValueError("sso_apps 里的值都要写成文字，back 可以是几个文字的列表")
        if not re.fullmatch(r"[a-z0-9-]{1,40}", row["id"]) or row["id"] in out:
            raise ValueError(f"sso_apps 里的 id 只能用小写字母、数字和横线，不能重复：{row['id']}")
        if len(row["secret"]) < 32:
            raise ValueError(f"sso_apps 里 {row['id']} 的 secret 太短，至少 32 个字符，用随机的")
        for back in many:
            to = urlsplit(back)
            if not (to.scheme == "https" or local and to.scheme == "http" and to.hostname in ("localhost", "127.0.0.1")) or not to.hostname or "#" in back or "*" in back:
                raise ValueError(f"sso_apps 里 {row['id']} 的回跳地址要写完整的 https 地址：{back}")
        if not many:
            raise ValueError(f"sso_apps 里 {row['id']} 没有写回跳地址")
        out[row["id"]] = App(row["id"], row["name"], row["secret"], many)
    return out


class Center:
    """给出的能力 sso。设置现读，改了马上生效。"""
    def __init__(self, kit):
        self.kit, self.host = kit, kit.host
        self._read, self._seen = {}, None
        self._open: dict[str, tuple[str, dict]] = {}  # 公开的那一半，读一次就记着，别的程序常来取

    def check(self) -> None:
        """启动时查一遍设置，写错了就不启动。"""
        self._ask()
        if (days := self.host.setting("sso_key_days")) and not 7 <= days <= 3650:
            raise ValueError("sso_key_days 要在 7 到 3650 之间，0 是不自动换")

    def _ask(self) -> dict[str, App]:
        got, to = _apps(self.host.setting("sso_apps"), self.host.setting("sso_localhost")), urlsplit(self.home)
        if got and (to.scheme != "https" or not to.hostname or to.path):
            raise ValueError("sso_origin 要写后台的完整地址，比如 https://admin.example.com，后面不带斜杠")
        return got

    @property
    def apps(self) -> dict[str, App]:
        """登记的程序。运行中改错了就一个都不认，等于关掉。"""
        now = self.host.setting("sso_apps"), self.host.setting("sso_localhost"), self.home
        if now != self._seen:
            try:
                got = self._ask()
            except ValueError as e:
                log.warning("单点登录先关着：%s", e)
                got = {}
            self._read, self._seen = got, now
        return self._read

    @property
    def home(self) -> str:
        return self.host.setting("sso_origin")

    @property
    def issuer(self) -> str:
        return self.home + PATH  # 定了就不能改，各程序靠它认人

    @property
    def vault(self):
        return self.kit.service("vault")

    @staticmethod
    def clock() -> int:
        return int(time.time())

    # ---------- 记住是谁送来的 ----------
    def hold(self, query: str) -> str:
        """请求加密后放在地址的 # 后面带着走，登录完再拿回来。改不了，也不占内存。"""
        return self.vault.seal("sso.ticket", json.dumps([self.clock(), query]))

    def held(self, ticket: str) -> tuple[int, str] | None:
        try:
            at, query = json.loads(self.vault.open("sso.ticket", ticket))
        except Exception:  # 不是这里发的
            return None
        return (at, query) if self.clock() - at < WAIT else None

    # ---------- 授权码 ----------
    def keep_code(self, db: Session, code: str, app: App, here, asked: dict) -> None:
        db.add(SsoCode(hash=digest(code), app=app.id, session=here.id, asked=asked, until=now_ms() + CODE_MS))

    def take_code(self, db: Session, code: str, app: App):
        """拿一次就没了，同时来两个也只有一个拿得到。"""
        row = db.execute(delete(SsoCode).where(SsoCode.hash == digest(code)).returning(SsoCode.app, SsoCode.session, SsoCode.asked, SsoCode.until)).first()
        if not row or row.app != app.id or row.until <= now_ms():
            return None
        me = Owner()
        return (row.asked, me) if any(s["id"] == row.session for s in self.kit.service("login").sessions(db, me)) else None

    # ---------- 谁来过 ----------
    def came(self, db: Session, app: str) -> None:
        if db.execute(update(SsoUsed).where(SsoUsed.app == app).values(at=now_ms())).rowcount:
            return
        try:
            with db.begin_nested():
                db.add(SsoUsed(app=app, at=now_ms()))
        except IntegrityError:  # 第一次就同时来了两个，另一个已经记下了
            pass

    def used(self, db: Session) -> dict[str, int]:
        return dict(db.execute(select(SsoUsed.app, SsoUsed.at)).all())

    # ---------- 签名钥匙 ----------
    def _rows(self, db: Session) -> list[SsoKey]:
        return list(db.scalars(select(SsoKey).where((SsoKey.retired.is_(None)) | (SsoKey.retired > now_ms() - DAY)).order_by(SsoKey.created.desc())))

    def _key(self, row: SsoKey) -> RSAKey | None:
        try:
            return RSAKey.import_key(self.vault.open("sso.key", row.sealed), {"kid": row.id, "use": "sig", "alg": ALG})
        except ValueError:  # 钥匙换过，或者被改过
            return None

    def _active(self, db: Session) -> RSAKey | None:
        """用来签的那把：没换下来的里面最新的，解不开的当作没有。"""
        return next((key for row in self._rows(db) if not row.retired and (key := self._key(row))), None)

    def _shown(self, db: Session) -> list[dict]:
        """每把钥匙公开的那一半。解私钥很慢，所以记着；私钥不记。"""
        now = {}
        for row in self._rows(db):
            if self._open.get(row.id, ("",))[0] == row.sealed:
                now[row.id] = self._open[row.id]
            elif key := self._key(row):
                now[row.id] = row.sealed, KeySet([key]).as_dict(private=False)["keys"][0]
        self._open = now
        return [shown for _, shown in now.values()]

    def _make(self, db: Session) -> None:
        if db.get_bind().dialect.name == "postgresql":  # 同时来两个只做一把。SQLite 本来就只有一个能写
            db.execute(select(func.pg_advisory_xact_lock(func.hashtextextended("sso key", 0))))
        if not self._active(db):
            self.new_key(db)

    def new_key(self, db: Session) -> None:
        """换一把新的签名钥匙，旧的再公布一天，好让各程序有时间来取。不提交。"""
        for row in db.scalars(select(SsoKey).where(SsoKey.retired.is_(None))):
            row.retired = now_ms()
        db.add(SsoKey(id=new_id(), sealed=self.vault.seal("sso.key", RSAKey.generate_key(2048).as_pem(private=True).decode())))
        db.flush()

    def public_keys(self, db: Session) -> dict:
        """公布出去的，含刚换下来的。一把都没有时现做一把。"""
        keys = self._shown(db)
        if not keys:
            self.host.release(db)  # 读的接口不能写，先把连接还掉，一个请求只占一个
            with self.host.session() as other:
                self._make(other)
                keys = self._shown(other)
                other.commit()
        return {"keys": keys}

    def signing_key(self, db: Session) -> RSAKey:
        if key := self._active(db):
            return key
        self._make(db)
        return self._active(db)

    def sweep(self, db: Session) -> None:
        db.execute(delete(SsoCode).where(SsoCode.until < now_ms()))
        db.execute(delete(SsoKey).where(SsoKey.retired < now_ms() - DAY))
        db.execute(delete(SsoUsed).where(SsoUsed.app.not_in(self.apps)))
        if days := self.host.setting("sso_key_days"):  # 写得太小的按 7 天算，免得天天换
            made = db.scalar(select(func.max(SsoKey.created)).where(SsoKey.retired.is_(None)))
            if made and made < now_ms() - max(7, days) * DAY:
                self.new_key(db)


class Owner:
    """只有一个站长，编号固定是 1，也就是证明里的 sub。"""
    id = 1
