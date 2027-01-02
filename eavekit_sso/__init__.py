"""单点登录：别的程序用这个站点的账号登录，标准的 OpenID Connect。声明和接线放这里。"""

from eavekit import Permission, Plugin, Setting, Task

from .api import build
from .center import READ, USE, Center
from .store import Base
from .text import T


class Sso(Plugin):
    name = "sso"
    title = "单点登录"
    tags = ("登录",)
    protocol = "0.1"
    version = "0.2.10"
    project = "eavekit/eavekit-plugin-sso"
    depends = ("eavekit/eavekit-plugin-login >=0.2,<0.4", "eavekit/eavekit-plugin-safety >=0.1,<0.2")
    needs = ("login", "vault", "safety")
    provides = ("sso",)
    metadata = Base.metadata
    sealed = (("sso_keys", "sealed", "sso.key"),)
    permissions = (Permission(USE, T("perm.use"), T("plugin.title")), Permission(READ, T("perm.read"), T("plugin.title")))
    settings = (
        Setting("sso_origin", T("set.origin"), "", T("set.origin.help"), careful=True),
        Setting("sso_apps", T("set.apps"), "", T("set.apps.help"), secret=True, careful=True),
        Setting("sso_owner", T("set.owner"), "", T("set.owner.help")),
        Setting("sso_localhost", T("set.local"), False, T("set.local.help"), careful=True),
        Setting("sso_key_days", T("set.key"), 0, T("set.key.help"), unit=T("unit.days"), least=0, most=3650, careful=True),
    )
    tasks = (Task("清理单点登录", "sweep", 1440, title=T("task.sweep")),)

    def setup(self, kit):
        self.kit, self.center = kit, Center(kit)
        kit.provide("sso", self.center)

    def start(self):
        self.center.check()

    def routers(self):
        return [build(self.kit, self.center)]

    def sweep(self, db):
        self.center.sweep(db)
        db.commit()
