"""用假的程序把登录走一遍，再把该拒绝的都试一遍。真的客户端库在 web/tests/sso.mjs。"""
import json
import time

import pytest
from eavekit import Refuse
from fakeapp import (
    ADMIN,
    APPS,
    BACK,
    SECRET,
    arrive,
    back,
    get_code,
    go_on,
    query,
    swap,
    ticket,
)
from joserfc import jwt
from joserfc.jwk import KeySet
from sqlalchemy import func, select, update

from eavekit_sso.store import Base, SsoCode, SsoKey, SsoUsed


def test_whole_way(bench):
    about = bench.out.get("/v1/sso/.well-known/openid-configuration").json()
    assert about["issuer"] == f"{ADMIN}/v1/sso" and about["code_challenge_methods_supported"] == ["S256"]
    proof, answer = arrive(bench)
    got = back(go_on(bench, answer).json()["to"])
    assert got["at"] == BACK and got["state"] == "st"
    reply = swap(bench, got["code"], proof)
    assert reply.status_code == 200 and reply.headers["cache-control"] == "no-store" and "refresh_token" not in reply.json()
    keys = bench.out.get("/v1/sso/keys").json()
    assert all(not {"d", "p", "q"} & set(k) for k in keys["keys"])
    said = jwt.decode(reply.json()["id_token"], KeySet.import_key_set(keys), ["RS256"]).claims
    assert (said["iss"], said["aud"], said["sub"], said["name"], said["nonce"], said["amr"]) == (about["issuer"], "notes", "1", "站长", "n1", ["link"])
    assert 0 < said["exp"] - time.time() <= 300 and abs(said["auth_time"] - time.time()) < 60
    assert bench.host.log == [("sso.login", "notes", "")]


def test_needs_login_first(bench):
    _, answer = arrive(bench)
    stranger = {"ticket": ticket(answer)}
    bench.safe.logins.clear()
    assert bench.admin.post("/admin/sso/continue", json=stranger).status_code == 401
    bench.login()
    assert "code" in back(bench.admin.post("/admin/sso/continue", json=stranger).json()["to"])
    assert bench.admin.post("/admin/sso/continue", json={"ticket": "乱写的"}).status_code == 410


@pytest.mark.parametrize("more", [
    {"redirect_uri": "https://evil.example/"}, {"redirect_uri": BACK + "/"}, {"redirect_uri": BACK + "?x=1"},
    {"redirect_uri": None}, {"client_id": "nobody"}, {"client_id": None}, {"redirect_uri": "https://other.example.com/back"}])
def test_never_jumps_to_an_unknown_place(bench, more):
    answer = arrive(bench, **more)[1]
    assert answer.status_code == 400 and "location" not in answer.headers


@pytest.mark.parametrize("more,why", [
    ({"code_challenge": None, "code_challenge_method": None}, "invalid_request"), ({"code_challenge_method": "plain"}, "invalid_request"),
    ({"code_challenge_method": None}, "invalid_request"),
    ({"response_type": "token"}, "unsupported_response_type"), ({"response_type": "id_token"}, "unsupported_response_type"),
    ({"response_type": "code id_token"}, "unsupported_response_type"),
    ({"scope": "profile"}, "invalid_scope"), ({"scope": None}, "invalid_scope")])
def test_bad_requests_go_back_without_a_code(bench, more, why):
    answer = arrive(bench, **more)[1]
    got = back(go_on(bench, answer).json()["to"])
    assert got["error"] == why and got["at"] == BACK and got["state"] == "st" and "code" not in got


def test_code_works_once(bench):
    proof, code = get_code(bench)
    assert swap(bench, code, proof).status_code == 200
    assert swap(bench, code, proof).json()["error"] == "invalid_grant"


@pytest.mark.parametrize("wrong,why", [
    ({"proof": "x" * 50}, "invalid_grant"), ({"proof": None}, "invalid_request"), ({"auth": ("notes", "no" * 20)}, "invalid_client"),
    ({"auth": ("other", "o" * 40)}, "invalid_grant"),
    ({"auth": None}, "invalid_client"), ({"redirect_uri": "https://evil.example/"}, "invalid_grant"), ({"grant_type": "client_credentials"}, "unsupported_grant_type"),
    ({"grant_type": "refresh_token"}, "unsupported_grant_type")])
def test_wrong_swaps(bench, wrong, why):
    proof, code = get_code(bench)
    assert swap(bench, code, **{"proof": proof, **wrong}).json()["error"] == why


def test_a_wrong_guess_burns_the_code(bench):
    proof, code = get_code(bench)
    swap(bench, code, "x" * 50)
    assert swap(bench, code, proof).json()["error"] == "invalid_grant"


def test_code_lasts_a_minute_and_is_not_kept_in_plain(bench):
    proof, code = get_code(bench)
    kept = bench.do(lambda db: str([db.execute(select(t)).all() for t in Base.metadata.sorted_tables]))
    assert code not in kept and SECRET not in kept
    assert 0 < bench.do(lambda db: db.scalar(select(SsoCode.until))) - time.time() * 1000 <= 60_000
    bench.do(lambda db: db.execute(update(SsoCode).values(until=1)))
    assert swap(bench, code, proof).json()["error"] == "invalid_grant"


def test_logging_out_kills_unused_codes(bench):
    proof, code = get_code(bench)
    bench.safe.logins.clear()
    assert swap(bench, code, proof).json()["error"] == "invalid_grant"


def test_secret_in_the_form_also_works(bench):
    """有的客户端库默认这样发。"""
    proof, code = get_code(bench)
    assert swap(bench, code, proof, auth=None, client_id="notes", client_secret=SECRET).status_code == 200


def test_silent_login_is_refused(bench):
    assert back(arrive(bench, prompt="none")[1].headers["location"])["error"] == "login_required"


def test_waiting_too_long(bench, monkeypatch):
    answer = arrive(bench)[1]
    monkeypatch.setattr(bench.center, "clock", lambda: int(time.time()) + 601)
    assert go_on(bench, answer).status_code == 410


def test_new_signing_key(bench):
    def sign():
        proof, code = get_code(bench)
        return swap(bench, code, proof).json()["id_token"]

    old = sign()
    bench.do(bench.center.new_key)
    keys, new = bench.out.get("/v1/sso/keys").json(), sign()
    assert len(keys["keys"]) == 2
    for token in (old, new):
        jwt.decode(token, KeySet.import_key_set(keys), ["RS256"])
    assert jwt.decode(old, KeySet.import_key_set(keys), ["RS256"]).header["kid"] != jwt.decode(new, KeySet.import_key_set(keys), ["RS256"]).header["kid"]
    bench.do(lambda db: db.execute(update(SsoKey).where(SsoKey.retired.is_not(None)).values(retired=1)))
    assert len(bench.out.get("/v1/sso/keys").json()["keys"]) == 1
    bench.do(bench.kit.plugins[1].sweep)
    assert bench.do(lambda db: db.scalar(select(func.count()).select_from(SsoKey))) == 1
    assert "PRIVATE KEY" not in bench.do(lambda db: db.scalar(select(SsoKey.sealed)))


def test_unreadable_key_is_replaced(bench):
    """vault 的钥匙换过，旧的签名钥匙打不开：现做一把新的，不会一直坏着。"""
    old = bench.out.get("/v1/sso/keys").json()["keys"]
    assert bench.out.get("/v1/sso/keys").json()["keys"] == old
    bench.do(lambda db: db.execute(update(SsoKey).values(sealed="x")))
    new = bench.out.get("/v1/sso/keys").json()["keys"]
    assert len(new) == 1 and new != old


def test_asked_to_verify_again(bench):
    """那个程序要求重新验证：没验证过的回 428，验证过再来就行。"""
    proof, answer = arrive(bench, prompt="login")
    bench.safe.logins["s1"].verified -= 60_000
    assert go_on(bench, answer).status_code == 428
    bench.safe.logins["s1"].verified += 120_000
    assert "code" in back(go_on(bench, answer).json()["to"])

def test_list_says_when_last_used(bench):
    used = lambda: {a["id"]: a["used"] for a in bench.admin.get("/admin/sso").json()["apps"]}
    proof, code = get_code(bench)
    swap(bench, code, "x" * 50)
    assert set(used().values()) == {None}  # 没换成的不算
    for _ in range(2):
        proof, code = get_code(bench)
        swap(bench, code, proof)
    assert abs(used()["notes"] / 1000 - time.time()) < 60 and used()["other"] is None
    bench.host.stored["sso_apps"] = json.dumps(APPS[1:])
    bench.do(bench.kit.plugins[1].sweep)
    assert bench.do(lambda db: db.scalar(select(func.count()).select_from(SsoUsed))) == 0


def test_key_changes_by_itself_when_asked(bench):
    kids = lambda: [k["kid"] for k in bench.out.get("/v1/sso/keys").json()["keys"]]
    old = kids()
    bench.do(lambda db: db.execute(update(SsoKey).values(created=SsoKey.created - 30 * 86_400_000)))
    bench.do(bench.kit.plugins[1].sweep)
    assert kids() == old  # 默认不换
    bench.host.stored["sso_key_days"] = 20
    for _ in range(2):  # 换过了就不再换
        bench.do(bench.kit.plugins[1].sweep)
    assert len(kids()) == 2 and kids()[1:] == old
    bench.do(lambda db: db.execute(update(SsoKey).values(created=SsoKey.created - 6 * 86_400_000)))
    for days in (1, -1, 9999):  # 太小的按 7 天算，不合范围的当没填，都不挡启动
        bench.host.stored["sso_key_days"] = days
        bench.kit.start()
        bench.do(bench.kit.plugins[1].sweep)
    assert len(kids()) == 2
    for days in (-1, 9999):
        with pytest.raises(Refuse):
            bench.kit.clean_setting("sso_key_days", days)


def test_list_shows_no_secret(bench):
    got = bench.admin.get("/admin/sso")
    assert got.json()["apps"][0] == {"id": "notes", "name": "便签", "hosts": ["notes.example.com"], "used": None} and SECRET not in got.text


BAD = [{"secret": "short"}, {"back": "http://notes.example.com/"}, {"back": "http://localhost:1/back"}, {"back": "https://*.example.com/"}, {"back": []},
       {"id": "有空 格"}, {"more": 1}]


@pytest.mark.parametrize("text", [*(json.dumps([{**APPS[0], **bad}]) for bad in BAD), "{}", "[1]", f'[{{"secret": "{SECRET}"'])
def test_bad_apps(bench, text):
    """启动时写错就不启动；运行中改错就先关着。报错里都没有密钥。"""
    bench.host.stored["sso_apps"] = text
    with pytest.raises(ValueError, match="sso_apps") as e:
        bench.kit.start()
    assert SECRET not in str(e.value) and e.value.__cause__ is None
    assert bench.out.get("/v1/sso/keys").status_code == 404


@pytest.mark.parametrize("origin", ["", "http://admin.example.com", ADMIN + "/"])
def test_origin_must_be_right(bench, origin):
    bench.host.stored["sso_origin"] = origin
    with pytest.raises(ValueError, match="sso_origin"):
        bench.kit.start()


def test_localhost_only_when_asked(bench):
    bench.host.stored |= {"sso_localhost": True, "sso_apps": json.dumps([{**APPS[0], "back": "http://localhost:1/back"}])}
    bench.kit.start()
    bench.host.stored["sso_apps"] = json.dumps([{**APPS[0], "back": "http://notes.example.com/"}])
    with pytest.raises(ValueError, match="https"):
        bench.kit.start()


@pytest.mark.parametrize("more", [{"client_id": "notes", "client_secret": SECRET}, {"client_secret": SECRET}, {"client_secret": "x"}, {"client_id": "other"}])
def test_only_one_identity_at_a_time(bench, more):
    proof, code = get_code(bench)
    assert swap(bench, code, proof, **more).json()["error"] == "invalid_request"


def test_wrong_header_is_not_saved_by_the_form(bench):
    proof, code = get_code(bench)
    assert swap(bench, code, proof, auth=("notes", "no" * 20), client_id="notes", client_secret=SECRET).status_code == 400


def test_off_until_an_app_is_written(bench):
    bench.host.stored |= {"sso_apps": "", "sso_origin": ""}
    bench.kit.start()
    for path in ("keys", ".well-known/openid-configuration", "authorize"):
        assert bench.out.get(f"/v1/sso/{path}").status_code == 404
    assert bench.out.post("/v1/sso/token").status_code == bench.admin.post("/admin/sso/continue", json={"ticket": "x"}).status_code == 404
    assert bench.admin.get("/admin/sso").json()["apps"] == []


def test_too_many_tries(bench):
    assert [arrive(bench)[1].status_code for _ in range(301)] == [303] * 300 + [429]


@pytest.mark.parametrize("bad", [{"id": 1}, {"secret": 10**40}, {"back": None}, {"back": [1]}, {"name": None}])
def test_wrong_kinds_of_values_close_it(bench, bad):
    """运行中把类型写错了，先当成关着，不是出错。"""
    bench.host.stored["sso_apps"] = json.dumps([{**APPS[0], **bad}])
    assert bench.out.get("/v1/sso/keys").status_code == 404


def test_no_address_means_closed(bench):
    bench.host.stored["sso_origin"] = ""
    assert bench.out.get("/v1/sso/.well-known/openid-configuration").status_code == 404
    bench.host.stored["sso_origin"] = ADMIN  # 填回去就好
    assert bench.out.get("/v1/sso/.well-known/openid-configuration").json()["issuer"] == f"{ADMIN}/v1/sso"


def test_in_english(bench):
    """报错跟着页面的语言走。转回应用以前的那句话也是。"""
    bench.host.languages = ("zh-CN", "en")
    en = {"accept-language": "en"}
    assert bench.admin.post("/admin/sso/continue", json={"ticket": "x"}, headers=en).json()["detail"] == "Sign-in timed out. Go back to the app and sign in again"
    got = bench.out.get("/v1/sso/authorize", params=query(client_id="nobody")[1], headers=en)
    assert got.status_code == 400 and got.text.startswith("Couldn't sign in.")
