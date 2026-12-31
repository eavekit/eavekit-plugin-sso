"""把 Authlib 接到这里的数据库和登录上。协议的检查都由 Authlib 做，这里只说：有哪些程序、码存在哪、登录的是谁。

只开授权码加 PKCE（S256，谁都要带），程序用密钥换令牌。别的做法都没有注册，来了就拒绝。
"""
import json
from dataclasses import dataclass
from functools import cached_property
from secrets import compare_digest, token_urlsafe
from urllib.parse import parse_qs

from authlib.oauth2 import AuthorizationServer
from authlib.oauth2.rfc6749 import (
    ClientMixin,
    InvalidRequestError,
    InvalidScopeError,
    OAuth2Payload,
    OAuth2Request,
    grants,
)
from authlib.oauth2.rfc6750 import BearerTokenGenerator
from authlib.oauth2.rfc7636 import CodeChallenge
from authlib.oidc.core import OpenIDCode, UserInfo
from authlib.oidc.core.models import AuthorizationCodeMixin, AuthorizationSessionMixin
from fastapi import Response

ALG, SCOPES = "RS256", ("openid", "profile")
TOKEN_SECONDS = 300  # 身份证明只用来登录那一下


class App(ClientMixin):
    """设置里登记的一个程序。"""
    def __init__(self, id: str, name: str, secret: str, back: list[str]):
        self.id, self.name, self.secret, self.back = id, name, secret, back
        self.client_metadata = {"id_token_signed_response_alg": ALG}

    def get_client_id(self):
        return self.id

    def get_default_redirect_uri(self):
        return None

    def get_allowed_scope(self, scope):
        asked = (scope or "").split()
        return " ".join(s for s in SCOPES if s in asked) if "openid" in asked else ""

    def check_redirect_uri(self, uri):
        return uri in self.back

    def check_client_secret(self, secret):
        return compare_digest(secret.encode(), self.secret.encode())

    def check_endpoint_auth_method(self, method, endpoint):
        return method in ("client_secret_basic", "client_secret_post")

    def check_response_type(self, kind):
        return kind == "code"

    def check_grant_type(self, kind):
        return kind == "authorization_code"


@dataclass(frozen=True)
class User:
    """证明说的那个人。id 是站点给他的编号，也就是证明里的 sub；session 是他的哪一次登录。"""
    id: int
    name: str
    session: str
    verified: int = 0
    way: str = ""


class Payload(OAuth2Payload):
    def __init__(self, *parts: str):
        self.parts = parts

    @cached_property
    def datalist(self):
        out = {}
        for part in self.parts:
            for k, v in parse_qs(part, keep_blank_values=True).items():
                out.setdefault(k, []).extend(v)
        return out

    @cached_property
    def data(self):
        return {k: v[0] for k, v in self.datalist.items()}


class Ask(OAuth2Request):
    """一次请求。只要地址、参数和身份头，不依赖网页框架。"""
    def __init__(self, method: str, uri: str, query: str = "", form: str = "", authorization: str = ""):
        super().__init__(method, uri, headers={"Authorization": authorization} if authorization else {})
        self.payload, self._args, self._form = Payload(query, form), Payload(query).data, Payload(form).data

    @property
    def args(self):
        return self._args

    @property
    def form(self):
        return self._form


class Visit(AuthorizationSessionMixin):
    """现在的这次登录，还没登录就是空的。asked_at 是那个程序把人送过来的时间，它要求重新登录时，要在这之后验证过才算。"""
    def __init__(self, here: User | None, asked_at: int):
        self.here, self.asked_at = here, asked_at

    def get_user(self):
        return self.here

    def get_request_time(self, request):
        return self.asked_at

    def end_request(self, request):
        pass

    def get_interaction_time(self, request, interaction):
        return self.here.verified // 1000 if self.here and interaction == "login" else None

    def is_consent_needed(self, request):
        return False  # 能来登录的程序都是站点自己登记的

    def get_amr(self):
        return [self.here.way]


class Code(AuthorizationCodeMixin):
    def __init__(self, asked: dict, user: User):
        self.asked, self.user = asked, user
        self.code_challenge, self.code_challenge_method = asked["challenge"], "S256"

    def get_redirect_uri(self):
        return self.asked["back"]

    def get_scope(self):
        return self.asked["scope"]

    def get_nonce(self):
        return self.asked["nonce"]

    def get_auth_time(self):
        return self.asked["auth_time"]

    def get_acr(self):
        return None

    def get_amr(self):
        return self.asked["amr"]


class CodeGrant(grants.AuthorizationCodeGrant):
    TOKEN_ENDPOINT_AUTH_METHODS = ["client_secret_basic", "client_secret_post"]

    def authenticate_token_endpoint_client(self):
        """身份只能给一份：请求头里给了，表单里就不能再给密钥或别的编号。"""
        form = self.request.form
        if "Authorization" in self.request.headers and "client_secret" in form:
            raise InvalidRequestError("Only one client authentication method is allowed.")
        client = super().authenticate_token_endpoint_client()
        if form.get("client_id", client.id) != client.id:
            raise InvalidRequestError("The 'client_id' does not match.")
        return client

    def save_authorization_code(self, code, request):
        data = request.payload.data
        self.server.center.keep_code(self.server.db, code, request.client, request.user, {
            "back": data["redirect_uri"], "scope": request.scope, "nonce": data.get("nonce"), "challenge": data["code_challenge"],
            "auth_time": request.auth_time, "amr": request.amr})

    def query_authorization_code(self, code, client):
        got = self.server.center.take_code(self.server.db, code, client)
        return got and Code(*got)

    def delete_authorization_code(self, code):
        pass  # 取的时候已经删了，试错一次也作废

    def authenticate_user(self, code):
        return code.user


class Pkce(CodeChallenge):
    """Authlib 默认只要求没有密钥的程序带，还允许 plain。这里谁都要带，只认 S256。"""
    SUPPORTED_CODE_CHALLENGE_METHOD = ["S256"]

    def is_code_challenge_required(self, request):
        return True


class IdToken(OpenIDCode):
    def __init__(self, issuer: str):
        super().__init__()
        self.issuer = issuer

    def exists_nonce(self, nonce, request):
        return False  # 重放靠码只能用一次挡住，nonce 由那个程序自己核对

    def get_client_algorithm(self, client):
        return ALG

    def get_client_claims(self, client):
        return {"iss": self.issuer, "exp": self.server.center.clock() + TOKEN_SECONDS}

    def generate_user_info(self, user, scope, claims):
        return UserInfo(sub=str(user.id), name=user.name).filter(scope, claims)


class Server(AuthorizationServer):
    def __init__(self, center, db):
        super().__init__()
        self.center, self.db = center, db
        # 协议要求给一个访问令牌。这里没有能用它打开的东西，所以随便给一个，不记下来
        self.register_token_generator("default", BearerTokenGenerator(lambda *_, **__: token_urlsafe(32), expires_generator=lambda *_: 60))
        self.register_grant(CodeGrant, [Pkce(), IdToken(center.issuer)])

    def query_client(self, client_id):
        return self.center.apps.get(client_id)

    def validate_requested_scope(self, scope):
        if "openid" not in (scope or "").split():  # 没有别的东西可给
            raise InvalidScopeError()

    def save_token(self, token, request):
        self.center.came(self.db, request.client.id)  # 令牌不存，只记这个程序来过

    def resolve_signing_key(self, alg):
        return self.center.signing_key(self.db)

    def create_oauth2_request(self, request):
        return request

    def handle_response(self, status, body, headers):
        return Response(json.dumps(body, ensure_ascii=False) if isinstance(body, dict) else body, status, dict(headers))

    def send_signal(self, *_, **__):
        pass
