"""单点登录：别的程序用这个站点的账号登录，标准的 OpenID Connect。声明和接线放这里。"""

from eavekit import Plugin, Setting, Task

from .api import build
from .center import Center
from .store import Base


class Sso(Plugin):
    name = "sso"
    title = "单点登录"
    tags = ("登录",)
    protocol = "0.1"
    version = "0.2.5"
    project = "eavekit/eavekit-plugin-sso"
    depends = ("eavekit/eavekit-plugin-login >=0.2,<0.3", "eavekit/eavekit-plugin-safety >=0.1,<0.2")
    needs = ("login", "vault", "safety")
    provides = ("sso",)
    metadata = Base.metadata
    sealed = (("sso_keys", "sealed", "sso.key"),)
    settings = (
        Setting("sso_origin", "后台的地址", "", "比如 https://admin.example.com，后面不带斜杠。定了就不能改，改了各程序会当成另一个登录中心", careful=True),
        Setting("sso_apps", "能来登录的程序", "", "JSON，写法见说明。里面有密钥，站点要当成秘密保存。空着就是关掉", secret=True, careful=True),
        Setting("sso_owner", "站长的名字", "站长", "写在给各程序的证明里"),
        Setting("sso_localhost", "回跳地址能写本机的", False, "只在自己电脑上调试时打开", careful=True),
        Setting("sso_key_days", "多久换一次签名钥匙", 0, "0 到 3650，0 是不自动换，不到 7 天按 7 天算", least=0, most=3650, careful=True),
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
