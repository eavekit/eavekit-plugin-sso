"""别人给的能力，都是假的：vault 加密，safety 限频，login 谁登录了。单独放一个文件，检查规矩时才不会混在一起。"""
import base64
import hashlib
from collections import Counter
from dataclasses import dataclass

from eavekit import Plugin
from fastapi import Depends, HTTPException, Request


class Me:
    id = 1


@dataclass
class Here:
    id: str
    verified: int
    way: str = "link"


class Limiter:
    def __init__(self, most, seconds):
        self.most, self.seen = most, Counter()

    def hit(self, who):
        self.seen[who] += 1
        return self.seen[who] <= self.most


class Safe(Plugin):
    name, protocol, provides = "safe", "0.1", ("vault", "safety", "login")

    def setup(self, kit):
        kit.provide("vault", self)
        kit.provide("safety", self)
        kit.provide("login", self)
        self.logins = {}

    def tag(self, use, value):
        return hashlib.sha256(f"{use}|{value}".encode()).hexdigest()[:32]

    def seal(self, use, text):
        return f"{use}.{base64.urlsafe_b64encode(text.encode()[::-1]).decode()}"

    def open(self, use, sealed):
        if not sealed.startswith(f"{use}."):
            raise ValueError(use)
        return base64.urlsafe_b64decode(sealed.removeprefix(f"{use}."))[::-1].decode()

    def limiter(self, most, seconds):
        return Limiter(most, seconds)

    def user(self, *perms):
        def who(request: Request):
            if request.headers.get("x-login") not in self.logins:
                raise HTTPException(401)
            return Me()

        return Depends(who)

    def session(self, request):
        return self.logins.get(request.headers.get("x-login"))

    def sessions(self, db, user):
        return [{"id": here.id} for here in self.logins.values()]
