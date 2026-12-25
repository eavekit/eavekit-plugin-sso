from typing import Annotated, Any
from urllib.parse import parse_qs, urlsplit

from authlib.oauth2 import OAuth2Error
from eavekit import public
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import PlainTextResponse, RedirectResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from .center import PATH, Center
from .oidc import ALG, SCOPES, Ask, Server, Visit


class Ticket(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ticket: str = Field(max_length=8000)


async def raw(request: Request) -> str:
    return (await request.body()).decode("utf-8", "replace")


def build(kit, center: Center) -> APIRouter:
    host, api = kit.host, APIRouter()
    asks, swaps = kit.service("safety").limiter(60, 900), kit.service("safety").limiter(60, 900)

    def visitor(request: Request) -> str:
        return kit.service("vault").tag("ip", host.client_ip(request))

    def is_on() -> None:
        if not center.apps:
            raise HTTPException(404, "没有开单点登录")

    Db, Me, Tag, on = Annotated[Session, host.db()], Annotated[Any, host.user()], Annotated[str, Depends(visitor)], Depends(is_on)

    def slow_down(limiter, tag: str) -> None:
        if not limiter.hit(tag):
            raise HTTPException(429, "来得太多了，15 分钟后再来")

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
            raise HTTPException(414, "地址太长了")
        answer, _, grant = grant_for(db, query, None, center.clock())
        if grant:
            return RedirectResponse(f"{center.home}/#sso={center.hold(query)}", 303)
        return answer if "location" in answer.headers else PlainTextResponse("这个程序没有登记，或者回跳地址对不上，不能从这里登录。", 400)

    @api.post("/admin/sso/continue", dependencies=[on])
    def go_on(body: Ticket, request: Request, me: Me, db: Db):
        """登录好了接着走，返回该跳到哪里。那个程序要求重新验证时回 428"""
        found = center.held(body.ticket)
        if not found:
            raise HTTPException(410, "等得太久了，回到刚才的程序再点一次登录")
        (at, query), here = found, kit.service("login").session(request)
        if not here:
            raise HTTPException(401, "请先登录")
        server, ask, grant = grant_for(db, query, here, at)
        if grant and "login" in grant.interactions:
            raise HTTPException(428, "要再验证一次身份")
        answer = server.create_authorization_response(ask, grant_user=here, grant=grant) if grant else server
        if "location" not in answer.headers:
            raise HTTPException(400, "这个程序没有登记，或者回跳地址对不上")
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
    def apps(me: Me, db: Db):
        """登记了哪些程序，只给名字、域名和最近一次登录"""
        used = center.used(db)
        return {"issuer": center.issuer, "apps": [{"id": a.id, "name": a.name, "hosts": sorted({urlsplit(b).netloc for b in a.back}), "used": used.get(a.id)}
                                                   for a in center.apps.values()]}

    return api
