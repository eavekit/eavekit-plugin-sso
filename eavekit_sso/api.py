from dataclasses import replace
from typing import Annotated, Any
from urllib.parse import parse_qs, urlsplit

from authlib.oauth2 import OAuth2Error
from eavekit import i18n, public
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import PlainTextResponse, RedirectResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from .center import PATH, READ, USE, Center
from .oidc import ALG, SCOPES, Ask, Server, Visit
from .text import T

TRIES = 300  # 15 分钟内同一个来源最多几次。一个单位的人常常共用一个地址，应用也是用一台服务器替所有人来换


class Ticket(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ticket: str = Field(max_length=8000)


async def raw(request: Request) -> str:
    return (await request.body()).decode("utf-8", "replace")


def build(kit, center: Center) -> APIRouter:
    host, api = kit.host, APIRouter()
    asks, swaps = kit.service("safety").limiter(TRIES, 900), kit.service("safety").limiter(TRIES, 900)

    def visitor(request: Request) -> str:
        return kit.service("vault").tag("ip", host.client_ip(request))

    def is_on() -> None:
        if not center.apps:
            raise HTTPException(404, i18n.local(T("off")))

    Db, Tag, on = Annotated[Session, host.db()], Annotated[str, Depends(visitor)], Depends(is_on)

    def slow_down(limiter, tag: str) -> None:
        if not limiter.hit(tag):
            raise HTTPException(429, i18n.local(T("slow")))

    def grant_for(db: Session, query: str, here, at: int):
        """检查这次请求。返回 (服务端, 请求, 许可)，不对的时候第三个是 None，第一个换成要回的话。"""
        server, ask = Server(center, db), Ask("GET", f"{center.issuer}/authorize?{query}", query)
        try:
            return server, ask, server.get_consent_grant(ask, session=Visit(here, at))
        except OAuth2Error as e:
            return server.handle_error_response(ask, e), ask, None

    @api.get(PATH + "/.well-known/openid-configuration", dependencies=[public("标准的说明文件，各程序靠它找到别的地址"), on])
    def about():
        """OpenID Connect 的说明文件"""
        issuer = center.issuer
        return {"issuer": issuer, "authorization_endpoint": f"{issuer}/authorize", "token_endpoint": f"{issuer}/token", "jwks_uri": f"{issuer}/keys",
                "scopes_supported": SCOPES, "response_types_supported": ["code"], "response_modes_supported": ["query"], "grant_types_supported": ["authorization_code"],
                "subject_types_supported": ["public"], "id_token_signing_alg_values_supported": [ALG], "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"], "claims_supported": ["sub", "name", "auth_time", "amr", "nonce"],
                "claims_parameter_supported": False, "request_parameter_supported": False, "request_uri_parameter_supported": False}

    @api.get(PATH + "/keys", dependencies=[public("只有公钥，各程序拿它核对身份证明是不是这里签的"), on])
    def keys(db: Db):
        """签名钥匙的公开部分"""
        return center.public_keys(db)

    @api.get(PATH + "/authorize", dependencies=[public("别的程序把人送到这里。只核对程序和回跳地址，然后转到管理页，登录了才往下走"), on])
    def authorize(request: Request, db: Db, tag: Tag):
        """登录的入口。没登记的程序和不对的回跳地址在这里就停下，不会跳走"""
        slow_down(asks, tag)
        query = request.url.query
        if len(query) > 4000:
            raise HTTPException(414, i18n.local(T("long")))
        answer, _, grant = grant_for(db, query, None, center.clock())
        if grant:
            return RedirectResponse(f"{center.home}/#sso={center.hold(query)}", 303)
        return answer if "location" in answer.headers else PlainTextResponse(i18n.local(T("bad.app.page")), 400)

    @api.post("/admin/sso/continue", dependencies=[on])
    def go_on(body: Ticket, request: Request, me: Annotated[Any, host.user(USE)], db: Db):
        """登录好了接着走，返回该跳到哪里。那个程序要求重新验证时回 428"""
        found = center.held(body.ticket)
        if not found:
            raise HTTPException(410, i18n.local(T("late")))
        (at, query), here = found, kit.service("login").session(request)
        if not here:
            raise HTTPException(401, i18n.local(T("first")))
        user = center.user(db, me.id, here.id)
        if not user:
            raise HTTPException(403, i18n.local(T("no.user")))
        user = replace(user, verified=here.verified, way=here.way)
        server, ask, grant = grant_for(db, query, user, at)
        if grant and "login" in grant.interactions:
            raise HTTPException(428, i18n.local(T("verify")))
        answer = server.create_authorization_response(ask, grant_user=user, grant=grant) if grant else server
        if "location" not in answer.headers:
            raise HTTPException(400, i18n.local(T("bad.app")))
        if grant and "code" in parse_qs(urlsplit(answer.headers["location"]).query):
            host.audit(db, me, "sso.login", grant.client.id, request=request)
        db.commit()
        return {"to": answer.headers["location"]}

    @api.post(PATH + "/token", dependencies=[public("各程序的服务器来换身份证明，凭自己的密钥、授权码和 PKCE"), on])
    def token(request: Request, body: Annotated[str, Depends(raw)], db: Db, tag: Tag) -> Response:
        """用授权码换身份证明"""
        slow_down(swaps, tag)
        answer = Server(center, db).create_token_response(Ask("POST", f"{center.issuer}/token", "", body, request.headers.get("authorization", "")))
        db.commit()  # 换没换成，码都用掉了
        return answer

    @api.get("/admin/sso")
    def apps(me: Annotated[Any, host.user(READ)], db: Db):
        """登记了哪些程序，只给名字、域名和最近一次登录"""
        used = center.used(db)
        return {"issuer": center.issuer, "apps": [{"id": a.id, "name": a.name, "hosts": sorted({urlsplit(b).netloc for b in a.back}), "used": used.get(a.id)}
                                                   for a in center.apps.values()]}

    return api
