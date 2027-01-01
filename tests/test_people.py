"""好几个人用的站点：发出去的证明是谁的就写谁，查不清楚一律拒绝。"""
import time

import pytest
from conftest import Bench, Site
from eavekit import Host, Person
from fakeapp import arrive, back, swap, ticket
from fastapi.testclient import TestClient
from joserfc import jwt
from joserfc.jwk import KeySet
from safe import Here, Me
from sqlalchemy import inspect, select, text, update

from eavekit_sso.store import SsoCode

USE, READ = "sso:use", "sso:read"


class Many(Site):
    """能查人的站点。grants 是谁有哪些权限，broken 写上哪个函数，它就报错。"""
    capabilities = frozenset({"people"})

    def __init__(self, folder):
        super().__init__(folder)
        self.persons = {1: Person(1, "甲"), 2: Person(2, "乙"), 3: Person(3, "丙")}
        self.grants = {1: {USE, READ}, 2: {USE}, 3: set()}
        self.broken = ""

    def fail(self, name, db):
        if self.broken == name:
            db.execute(text("select * from no_such_table"))

    def people(self, db, ids):
        self.fail("people", db)
        return {i: self.persons[i] for i in ids if i in self.persons}

    def person(self, db, id):
        self.fail("person", db)
        it = self.persons.get(id)
        return Me(id) if it and it.active else None

    def can(self, user, perm):
        if self.broken == "can":
            raise RuntimeError("查不了权限")
        return perm in self.grants.get(user.id, ())

    def audit(self, db, user, action, target="", detail="", request=None):
        self.log.append((user.id, action, target))


class Town(Bench):
    def login(self):
        for n in (1, 2, 3):
            self.safe.logins[f"s{n}"] = Here(f"s{n}", int(time.time() * 1000), user=n)

    def page(self, n):
        return TestClient(self.admin.app, base_url=self.admin.base_url, headers={"x-login": f"s{n}"})

    def go(self, n, answer):
        return self.page(n).post("/admin/sso/continue", json={"ticket": ticket(answer)})

    def code(self, n, **more):
        proof, answer = arrive(self, **more)
        return proof, back(self.go(n, answer).json()["to"])["code"]

    def said(self, reply):
        assert reply.status_code == 200, reply.text
        return jwt.decode(reply.json()["id_token"], KeySet.import_key_set(self.out.get("/v1/sso/keys").json()), ["RS256"]).claims


@pytest.fixture
def town(tmp_path):
    host = Many(tmp_path)
    it = Town(host)
    yield it
    it.kit.stop()
    host.eng.dispose()


def refused(reply):
    return reply.status_code == 400 and reply.json()["error"] == "invalid_grant"


def test_everyone_is_themselves(town):
    """两个人交错着登录，各换各的，操作记录也记在各自名下。"""
    one, two = town.code(1), town.code(2)
    second, first = town.said(swap(town, two[1], two[0])), town.said(swap(town, one[1], one[0]))
    assert (first["sub"], first["name"]) == ("1", "甲") and (second["sub"], second["name"]) == ("2", "乙")
    assert town.host.log == [(1, "sso.login", "notes"), (2, "sso.login", "notes")]


def test_old_name_setting_only_names_the_first_account(town):
    """老站点填过站长的名字，编号 1 照旧用它，别人不会也叫站长。"""
    town.host.stored["sso_owner"] = "站长"
    names = {n: town.said(swap(town, code, proof))["name"] for n in (1, 2) for proof, code in [town.code(n)]}
    assert names == {1: "站长", 2: "乙"}


def test_someone_elses_code_is_useless(town):
    """拿着自己的 PKCE 去用别人的码，换不到，别人的码也作废。"""
    (mine, _), (theirs, code) = town.code(2), town.code(1)
    assert refused(swap(town, code, mine)) and refused(swap(town, code, theirs))


def test_without_permission(town):
    _, answer = arrive(town)
    assert town.go(3, answer).status_code == 403
    assert [town.page(n).get("/admin/sso").status_code for n in (1, 2, 3)] == [200, 403, 403]
    assert town.do(lambda db: db.execute(select(SsoCode)).all()) == [] and town.host.log == []


@pytest.mark.parametrize("change", [
    lambda t: t.host.persons.update({2: Person(2, "乙", False)}), lambda t: t.host.persons.pop(2), lambda t: t.host.grants.update({2: set()}),
    lambda t: t.safe.logins.pop("s2"), lambda t: setattr(t.safe.logins["s2"], "user", 1)], ids=["停用", "删除", "收回权限", "退出", "会话换了人"])
def test_taken_back_after_the_code_was_given(town, change):
    """码发出去以后才停用、收回或退出的，马上就换不到，恢复了也不能再用同一个码。"""
    proof, code = town.code(2)
    kept = dict(town.host.persons), dict(town.host.grants)
    change(town)
    assert refused(swap(town, code, proof))
    (town.host.persons, town.host.grants), _ = kept, town.login()
    assert refused(swap(town, code, proof))
    proof, code = town.code(2)
    assert town.said(swap(town, code, proof))["sub"] == "2"


@pytest.mark.parametrize("what", ["people", "person", "can"])
def test_errors_mean_no(town, what):
    """查人或查权限出错：换证明时拒绝，码作废；发码时也拒绝。数据库报错以后连接还能用。"""
    proof, code = town.code(2)
    town.host.broken = what
    assert refused(swap(town, code, proof))
    _, answer = arrive(town)
    if what != "can":  # can 出错时 host.user 自己先报错，也发不出码
        assert town.go(2, answer).status_code == 403
    assert town.do(lambda db: town.center.user(db, 2, "s2")) is None
    town.host.broken = ""
    assert refused(swap(town, code, proof))


def test_login_lookup_error_means_no(town, monkeypatch):
    proof, code = town.code(2)
    monkeypatch.setattr(town.safe, "sessions", lambda db, user: 1 / 0)
    assert refused(swap(town, code, proof))
    assert town.go(2, arrive(town)[1]).status_code == 403


def test_session_must_belong_to_the_same_person(town, monkeypatch):
    """登录插件说的会话和站点认出的人对不上，不发码。"""
    monkeypatch.setattr(town.safe, "session", lambda request: town.safe.logins["s1"])
    assert town.go(2, arrive(town)[1]).status_code == 403
    assert town.go(1, arrive(town)[1]).status_code == 200


@pytest.mark.parametrize("id", [None, 0, -1, True, "1", 9])
def test_strange_numbers(town, id):
    town.host.can = lambda user, perm: True
    town.safe.logins["s9"] = Here("s9", 0, user=id)
    assert town.do(lambda db: town.center.user(db, id, "s9")) is None


def test_site_that_can_not_look_people_up(bench):
    """不能查人的站点：编号 1 照旧能用，别人一律拒绝，不会变成站长。"""
    assert "people" not in bench.host.capabilities
    bench.safe.logins["s1"].user = 2
    assert bench.admin.post("/admin/sso/continue", json={"ticket": ticket(arrive(bench)[1])}).status_code == 403


def test_verify_again_is_about_the_same_person(town):
    proof, answer = arrive(town, prompt="login")
    town.safe.logins["s2"].verified -= 60_000
    town.safe.logins["s1"].verified += 60_000  # 别人刚验证过不算
    assert town.go(2, answer).status_code == 428
    town.safe.logins["s2"].verified += 120_000
    code = back(town.go(2, answer).json()["to"])["code"]
    assert town.said(swap(town, code, proof))["sub"] == "2"


def test_codes_from_the_old_version(town):
    """0.2.7 的表补上一列，已有的码没写是谁，作废；退回 0.2.7 时它不写这一列，也存得进去。"""
    proof, code = town.code(1)
    town.do(lambda db: db.execute(update(SsoCode).values(user_id=None)))
    assert refused(swap(town, code, proof))
    with town.host.eng.begin() as db:
        db.execute(text("alter table sso_codes drop column user_id"))
    town.kit.prepare()
    column = next(c for c in inspect(town.host.eng).get_columns("sso_codes") if c["name"] == "user_id")
    assert column["nullable"]
    proof, code = town.code(2)
    assert town.said(swap(town, code, proof))["sub"] == "2"


class NoPerson(Many):
    """写了 people 能力，但没有实现 person() 的站点。"""
    person = Host.person

    def who_can(self, db, perm):
        self.fail("who_can", db)
        return [i for i, p in self.persons.items() if p.active and perm in self.grants.get(i, ())]


@pytest.fixture
def bare(tmp_path):
    host = NoPerson(tmp_path)
    it = Town(host)
    yield it
    it.kit.stop()
    host.eng.dispose()


def test_site_without_person(bare):
    """没有 person() 也能用，每个人还是自己。"""
    for n, name in ((1, "甲"), (2, "乙")):
        proof, code = bare.code(n)
        said = bare.said(swap(bare, code, proof))
        assert (said["sub"], said["name"]) == (str(n), name)
    assert bare.go(3, arrive(bare)[1]).status_code == 403


@pytest.mark.parametrize("change", [
    lambda t: t.host.persons.update({2: Person(2, "乙", False)}), lambda t: t.host.persons.pop(2), lambda t: t.host.grants.update({2: set()}),
    lambda t: t.safe.logins.pop("s2"), lambda t: setattr(t.safe.logins["s2"], "user", 1),
    lambda t: setattr(t.host, "broken", "people"), lambda t: setattr(t.host, "broken", "who_can"),
    lambda t: setattr(t.host, "who_can", lambda db, perm: Host.who_can(t.host, db, perm))],
    ids=["停用", "删除", "收回权限", "退出", "会话换了人", "查人出错", "查权限出错", "没有实现 who_can"])
def test_site_without_person_is_as_strict(bare, change):
    proof, code = bare.code(2)
    change(bare)
    assert refused(swap(bare, code, proof))


def test_broken_person_is_not_skipped(town, monkeypatch):
    """实现了 person() 但它出错，照样拒绝，不改走别的路。"""
    def person(db, id):
        raise NotImplementedError

    proof, code = town.code(2)
    monkeypatch.setattr(town.host, "person", person)
    monkeypatch.setattr(town.host, "who_can", lambda db, perm: [1, 2])
    assert refused(swap(town, code, proof))
