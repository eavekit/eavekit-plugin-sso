"""一个假的站点。默认用 SQLite，EAVEKIT_TEST_DB 指到 PostgreSQL 的空库就换成它，会清空那个库的 public。"""

import json
import os
import time

import pytest
from eavekit import Host, Kit
from fakeapp import ADMIN, APPS
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from safe import Here, Safe
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session
from sqlalchemy.pool import QueuePool

from eavekit_sso import Sso

PG = os.environ.get("EAVEKIT_TEST_DB")
# 能力由假的站点自己给，和真站点在 site.toml 里写 [replace] 一样
OURS = {"eavekit/eavekit-plugin-login": "site", "eavekit/eavekit-plugin-safety": "site"}


class Site(Host):
    """谁登录了都问登录插件。"""

    def __init__(self, folder):
        # 只有一个连接：一个请求占了两个就会卡住，测试里马上能发现
        self.eng = create_engine(PG or f"sqlite:///{folder}/t.db", poolclass=QueuePool, pool_size=1, max_overflow=0, pool_timeout=3)
        self.stored, self.log = {"sso_origin": ADMIN, "sso_apps": json.dumps(APPS)}, []
        if PG:
            with self.eng.begin() as c:
                c.execute(text("DROP SCHEMA public CASCADE"))
                c.execute(text("CREATE SCHEMA public"))

    def engine(self):
        return self.eng

    def session(self):
        return Session(self.eng)

    def db(self):
        def get():
            with self.session() as db:
                yield db

        return Depends(get)

    def user(self, *perms):
        return self.kit.service("login").user(*perms)

    def can(self, user, perm):
        return True

    def setting(self, key, default=None):
        return self.stored.get(key, default)

    def audit(self, db, user, action, target="", detail="", request=None):
        self.log.append((action, target, detail))


@pytest.fixture
def site(tmp_path):
    it = Site(tmp_path)
    yield it
    it.eng.dispose()


class Bench:
    """admin 是登录了的页面，out 是别的程序和没登录的人。"""

    def __init__(self, site):
        self.host, self.safe = site, Safe()
        self.kit = site.kit = Kit(site, [self.safe, Sso()], replace=OURS)
        self.center = self.kit.service("sso")
        self.kit.prepare()
        self.kit.start()
        app = FastAPI()
        app.include_router(self.kit.router())
        self.out = TestClient(app, base_url=ADMIN)
        self.admin = TestClient(app, base_url=ADMIN, headers={"x-login": "s1"})
        self.login()

    def login(self):
        self.safe.logins["s1"] = Here("s1", int(time.time() * 1000))

    def do(self, fn):
        with self.host.session() as db:
            got = fn(db)
            db.commit()
            return got


@pytest.fixture
def bench(site):
    it = Bench(site)
    yield it
    it.kit.stop()


@pytest.fixture
def kit(bench):
    return bench.kit
