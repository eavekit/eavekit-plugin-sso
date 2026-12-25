"""假的程序，用单点登录进来。"""
import base64
import hashlib
import secrets
from urllib.parse import parse_qs, urlsplit

ADMIN = "https://admin.example.com"
SECRET, BACK = "s" * 40, "https://notes.example.com/back"
APPS = [
    {"id": "notes", "name": "便签", "secret": SECRET, "back": [BACK]},
    {"id": "other", "name": "另一个", "secret": "o" * 40, "back": "https://other.example.com/back"},
]


def query(**more):
    proof = secrets.token_urlsafe(48)
    asked = {"response_type": "code", "client_id": "notes", "redirect_uri": BACK, "scope": "openid profile", "state": "st", "nonce": "n1",
             "code_challenge": base64.urlsafe_b64encode(hashlib.sha256(proof.encode()).digest()).decode().rstrip("="), "code_challenge_method": "S256", **more}
    return proof, {k: v for k, v in asked.items() if v is not None}


def arrive(bench, **more):
    proof, asked = query(**more)
    return proof, bench.out.get("/v1/sso/authorize", params=asked, follow_redirects=False)


def ticket(answer):
    where = answer.headers["location"]
    assert answer.status_code == 303 and where.startswith(f"{ADMIN}/#sso=")
    return where.split("#sso=")[1]


def go_on(bench, answer):
    return bench.admin.post("/admin/sso/continue", json={"ticket": ticket(answer)})


def back(to):
    parts = urlsplit(to)
    return {"at": f"{parts.scheme}://{parts.netloc}{parts.path}", **{k: v[0] for k, v in parse_qs(parts.query).items()}}


def get_code(bench, **more):
    proof, answer = arrive(bench, **more)
    return proof, back(go_on(bench, answer).json()["to"])["code"]


def swap(bench, code, proof, auth=("notes", SECRET), **more):
    data = {"grant_type": "authorization_code", "code": code, "redirect_uri": BACK, "code_verifier": proof, **more}
    return bench.out.post("/v1/sso/token", data={k: v for k, v in data.items() if v is not None}, auth=auth, headers={"origin": ""})
