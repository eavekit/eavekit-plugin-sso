<img src="docs/banner.svg" width="100%" alt="单点登录：一把钥匙，开好几扇门">

# 单点登录

一把钥匙开好几扇门：你自己的几个程序，都用这个站点的登录进去，不用每个都登记一遍手机。

## 做什么

- 用标准的 OpenID Connect，支持它的程序填几项就能接上。
- 那个程序只拿到一份签过名的证明：这是站长、什么时候登录的、用的哪种方式。
- 只认你登记过的程序和回跳地址，差一个字都不跳。
- 看得到每个程序最近一次登录是什么时候。
- 签名钥匙能定期自己换。

不做的：

- 不给访问站点数据的权限，不管那个程序里能做什么，也不管它自己的登录状态。
- 程序不能自己来登记，只能由站长写在设置里。
- 在这里退出，别的程序不会跟着退出。

**登录中心停了，新的登录就进不来**，所以每个程序都要另外留一条自己的路。登录怎么走、为什么这样取舍，见 [docs/how-it-works.md](docs/how-it-works.md)。

## 安装和开关

```bash
pip install vendor/*.whl
```

```python
kit = Kit(Site(), [Login(), Sso()])
```

1. 填 `sso_origin` 和 `sso_apps` 才会开，空着时公开的接口都回 404。写法：

```json
[{"id": "notes", "name": "便签", "secret": "随机的，至少 32 个字符", "back": "https://notes.example.com/back"}]
```

   `id` 只能用小写字母、数字和横线。`back` 是登录完送回哪里，要 https，可以写成 `["…", "…"]` 登记几个。启动时写错就报错；运行中改错就先关着，日志里会说，不带密钥。

2. 在那个程序里填：

| 要填的 | 填什么 |
|---|---|
| 发行方（issuer） | `https://后台域名/v1/sso`，别的地址它会自己找到 |
| 程序编号（client id）和密钥 | 上面的 `id` 和 `secret` |
| 范围（scope） | `openid profile` |
| PKCE | 打开，用 `S256` |

3. 页面要做一件事：地址是 `#sso=一串` 时，登录好以后把那一串交给 `POST /admin/sso/continue`，再跳到它回的 `to`。逻辑在 `web/index.js`。

页面用现成的：`import sso from 'eavekit-sso-web/page.js'`，把 `sso(host)` 放进 `createKit` 的 `plugins`。装了插件管理的站点，在后台装上就有。接住别的程序送来的人，还要站点在登录页做，见上面第 3 步。

要协议 0.1，SQLite、PostgreSQL、MySQL、MariaDB 都行，不用参数。

不要它：清空 `sso_apps` 就停了，不用重启；或者从清单里去掉，重启。

## 依赖

- 要一起装：[登录](https://github.com/eavekit/eavekit-plugin-login) 0.2.x、[安全防护](https://github.com/eavekit/eavekit-plugin-safety) 0.1.x。站点自己给 `login`、`vault`、`safety` 的，在 `site.toml` 里写明替代，不然启动时报错，报错里有写法：

```toml
[replace]
"eavekit/eavekit-plugin-login" = "site"
"eavekit/eavekit-plugin-safety" = "site"
```

- 必须有的：三个能力，由站点或别的插件提供。

| 能力 | 用到的 |
|---|---|
| `login` | `session(request)` 这个请求是哪次登录，要有 `id`、`verified`（毫秒）、`way`；`sessions(db, user)` 还登录着的，看那次登录退出没有。站点的 `host.user()` 也要由它来认人 |
| `vault` | `seal(用途, 文字)`、`open(用途, 密文)` 打不开抛 `ValueError`，`tag(用途, 值)`。用途是 `sso.key`、`sso.ticket`、`ip`，封出来的要能直接放进地址 |
| `safety` | `limiter(几次, 几秒)`，它的 `hit(谁)` 说还行不行 |

- 给别人用的：能力 `sso`。`new_key(db)` 马上换一把签名钥匙，不提交；`issuer` 是发行方。
- 不连外面的服务。

## 设置

| 键 | 名字 | 默认 | 说明 |
|---|---|---|---|
| `sso_origin` | 后台的地址 | 空 | 比如 `https://admin.example.com`，后面不带斜杠。**定了就不能改** |
| `sso_apps` | 能来登录的程序 | 空 | JSON，写法见上面。里面有密钥，站点要当成秘密保存。空着就是关掉 |
| `sso_owner` | 站长的名字 | `站长` | 写在证明的 `name` 里 |
| `sso_localhost` | 回跳地址能写本机的 | 关 | 只在自己电脑上调试时打开，才能用 `http://localhost` |
| `sso_key_days` | 多久换一次签名钥匙 | `0` | 0 到 3650 天，0 是不自动换，不到 7 天按 7 天算。旧的再公布一天，各程序会自己来取新的 |

## 权限

没有。登录了就能用。

## 接口

| 接口 | 谁能调 | 做什么 |
| --- | --- | --- |
| `GET /v1/sso/.well-known/openid-configuration` | 公开，标准的说明文件，各程序靠它找到别的地址 | OpenID Connect 的说明文件 |
| `GET /v1/sso/keys` | 公开，只有公钥，各程序拿它核对身份证明是不是这里签的 | 签名钥匙的公开部分 |
| `GET /v1/sso/authorize` | 公开，别的程序把人送到这里。只核对程序和回跳地址，然后转到管理页，登录了才往下走 | 登录的入口。没登记的程序和不对的回跳地址在这里就停下，不会跳走 |
| `POST /admin/sso/continue` | 登录 | 登录好了接着走，返回该跳到哪里。那个程序要求重新验证时回 428 |
| `POST /v1/sso/token` | 公开，各程序的服务器来换身份证明，凭自己的密钥、授权码和 PKCE | 用授权码换身份证明 |
| `GET /admin/sso` | 登录 | 登记了哪些程序，只给名字、域名和最近一次登录 |

## 数据表

| 表 | 存什么 | 有没有个人信息 |
|---|---|---|
| `sso_keys` | 签名用的钥匙，加密。换下来的再公布一天 | 没有 |
| `sso_used` | 每个程序最近一次登录成功是什么时候 | 站长登录的时间 |
| `sso_codes` | 发出去还没用的授权码，只存指纹 | 没有 |

## 停用和移除

清空 `sso_apps` 就停了，各程序自己的登录状态不受影响，只是不能再从这里登录。先确认每个程序都有别的路进。不再要了，删三张 `sso_` 开头的表；以后重装会换新的签名钥匙，各程序会自己来取。

## 升级记录

### 0.2.6

MySQL、MariaDB 也能用了，以前在 MySQL 上换不到登录凭据。别的没有变。

要框架 0.1.25。没有升级步骤，能直接退回 0.2.5。

### 0.2.5

前端的写法换成 `blocks`，`ssoPlugin({ menus })` 改成 `ssoPlugin({ blocks })`，页面和地址不变。写明了库里哪几列是加密的，换主密钥前站点能自己核对，不用另外记。带上两张截图，插件管理 0.5.0 起在市场里看得到。页面上的时间按站点设的时区写（`host.zone`），站点没说就按设备的。

要框架 0.1.23，它不再认老写法。没有升级步骤。要退回 0.2.4，框架一起退到 0.1.22。

### 0.2.4

写上了标签，简介换成好懂的一句，插件管理 0.3.2 起看得到。功能没变，没有升级步骤，能直接退回 0.2.3。

### 0.2.3

后台有现成的一页，看有哪些程序能用这里登录，装了插件管理的站点，装上就有。要框架 0.1.10。自己给 `login`、`vault`、`safety` 的站点，升级时在 `site.toml` 加上“依赖”里写的替代。没有升级步骤，能直接退回 0.2.2。

### 0.2.2

换钥匙的天数只收 0 到 3650，不到 7 天的按 7 天算。已经存着的不合范围，当成不自动换，记进日志，不再挡住启动。没有升级步骤。要退回 0.2.1，填过 1 到 6 天的先改成 7，不然起不来。

### 0.2.1

后台能按名字找到它来安装。改设置都要重新验证身份，站长的名字除外。要框架 0.1.5。没有升级步骤，能直接退回 0.2.0。

### 0.2.0

能看到每个程序最近一次登录，能定期自动换签名钥匙，默认不换。各程序来取公钥快了很多。多一张表 `sso_used`，由 `kit.prepare()` 自己建。没有升级步骤，能直接退回 0.1.0。

### 0.1.0

第一版，没有升级步骤。原来就有这两张表的站点直接接着用，后台地址没变的话各程序不用重新登记。

## 动手改

```bash
pip install vendor/*.whl
pip install --find-links vendor -e '.[dev]'
pytest && (cd web && node --test)
```

[怎么测](https://github.com/eavekit/eavekit/blob/main/docs/test-a-plugin.md) · [怎么发版](https://github.com/eavekit/eavekit/blob/main/docs/release.md)
