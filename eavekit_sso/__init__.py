"""单点登录：别的程序用这个站点的账号登录，标准的 OpenID Connect。声明和接线放这里。"""

from eavekit import Permission, Plugin, Setting, Task

from .api import build
from .center import READ, USE, Center
from .store import Base


class Sso(Plugin):
    name = "sso"
    title = "单点登录"
    tags = ("登录",)
    protocol = "0.1"
    version = "0.2.8"
    project = "eavekit/eavekit-plugin-sso"
    depends = ("eavekit/eavekit-plugin-login >=0.2,<0.4", "eavekit/eavekit-plugin-safety >=0.1,<0.2")
    needs = ("login", "vault", "safety")
    provides = ("sso",)
    metadata = Base.metadata
    sealed = (("sso_keys", "sealed", "sso.key"),)
    permissions = (Permission(USE, "使用单点登录", "单点登录"), Permission(READ, "查看单点登录应用", "单点登录"))
    settings = (
        Setting("sso_origin", "后台地址", "", "例如 https://admin.example.com，末尾不带斜杠。设置后请勿更改，否则各应用会将其视为另一个登录中心", careful=True),
        Setting("sso_apps", "单点登录应用", "", "JSON 格式，见说明文档。包含密钥，加密保存。留空则停用", secret=True, careful=True),
        Setting("sso_owner", "站长名称", "", "写入提供给各应用的身份令牌，只用于编号为 1 的账号。留空则使用该账号的名称"),
        Setting("sso_localhost", "允许本机回调地址", False, "仅供本机调试时启用", careful=True),
        Setting("sso_key_days", "签名密钥轮换周期", 0, "0 到 3650，0 表示不自动轮换，少于 7 天按 7 天计算", unit="天", least=0, most=3650, careful=True),
    )
    tasks = (Task("清理单点登录", "sweep", 1440),)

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
