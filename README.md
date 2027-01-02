<img src="docs/banner.svg" width="100%" alt="单点登录：一把钥匙，开好几扇门">

# 单点登录

简体中文 | [English](README.en.md)

[![版本](https://img.shields.io/badge/%E7%89%88%E6%9C%AC-0.2.10-blue)](https://github.com/eavekit/eavekit-plugin-sso/releases/latest)
[![测试](https://github.com/eavekit/eavekit-plugin-sso/actions/workflows/check.yml/badge.svg?event=pull_request)](https://github.com/eavekit/eavekit-plugin-sso/actions/workflows/check.yml)
[![框架](https://img.shields.io/badge/%E6%A1%86%E6%9E%B6-%E2%89%A5%200.1.32-blue)](https://github.com/eavekit/eavekit/releases)
[![Python](https://img.shields.io/badge/Python-%E2%89%A5%203.12-blue)](https://www.python.org/downloads/)

让多个应用使用本站账号登录。

## 做什么

- 使用标准的 OpenID Connect，支持该标准的应用填写几项设置即可接入，无需在每个应用中分别登记设备。
- 应用只获得一份已签名的身份证明，包含登录的是哪个账号、登录时间和登录方式。
- 支持多个账号，每个人以自己的身份进入应用，没有权限的不能使用。
- 只接受已登记的应用和回调地址，不完全一致时不跳转。
- 查看每个应用最近一次登录的时间。
- 签名密钥可以定期自动轮换。
- 界面支持简体中文和英文。

不支持：

- 授予访问站点数据的权限，也不管理应用内的权限和登录状态。
- 应用自行登记，只能由站长在设置中填写。
- 统一退出。在本站退出登录、停用账号或收回权限后，已经登录的应用不会一起退出，需要在该应用中处理。

**单点登录停止运行时，应用无法通过它登录**，因此每个应用都需要另外保留一种登录方式。登录流程和设计取舍见 [docs/how-it-works.md](docs/how-it-works.md)。

## 安装和开关

需要协议 0.1、框架 0.1.32，支持 SQLite、PostgreSQL、MySQL 和 MariaDB，创建插件时无需参数。

```bash
pip install vendor/*.whl
```

```python
kit = Kit(Site(), [Login(), Sso()])
```

1. 填写 `sso_origin` 和 `sso_apps` 后启用，留空时公开的接口都返回 404。写法：

```json
[{"id": "notes", "name": "便签", "secret": "随机的，至少 32 个字符", "back": "https://notes.example.com/back"}]
```

   `id` 只能使用小写字母、数字和横线。`back` 为登录后的回调地址，需要使用 https，可以写成 `["…", "…"]` 登记多个。启动时填写有误会报错；运行中填写有误时停用，并在日志中说明，日志不包含密钥。

2. 在应用中填写：

| 项目 | 内容 |
|---|---|
| 发行方（issuer） | `https://后台域名/v1/sso`，其他地址自动获取 |
| 应用编号（client id）和密钥 | 上面的 `id` 和 `secret` |
| 范围（scope） | `openid profile` |
| PKCE | 启用，使用 `S256` |

3. 登录页面需要处理 `#sso=一串` 形式的地址：登录后将该内容提交给 `POST /admin/sso/continue`，再跳转到返回的 `to`。逻辑在 `web/index.js` 中。

安装了插件管理的站点，在后台安装后即可使用。自行接入页面时：

```js
import sso from 'eavekit-sso-web/page.js'
```

将 `sso(host)` 放进 `createKit` 的 `plugins`。从其他应用跳转来的登录，仍需要站点按第 3 步处理。

停用：清空 `sso_apps` 后立即停用，无需重启；或从清单中移除插件，然后重启。

## 依赖

- 要一起装：[登录](https://github.com/eavekit/eavekit-plugin-login) 0.2.x 或 0.3.x、[安全防护](https://github.com/eavekit/eavekit-plugin-safety) 0.1.x。站点自行提供 `login`、`vault`、`safety` 时，在 `site.toml` 中写明替代，否则启动时报错，报错中有写法：

```toml
[replace]
"eavekit/eavekit-plugin-login" = "site"
"eavekit/eavekit-plugin-safety" = "site"
```

- 必需：三个能力，由站点或其他插件提供。

| 能力 | 使用的函数 |
|---|---|
| `login` | `session(request)` 返回请求对应的登录，需要包含 `id`、`verified`（毫秒）和 `way`；`sessions(db, user)` 返回仍在登录的设备，只能包含 `user` 自己的，用于检查该次登录属于谁、是否已退出。站点的 `host.user()` 也需要通过它识别用户 |
| `vault` | `seal(用途, 文字)` 加密，`open(用途, 密文)` 解密，无法解密时抛出 `ValueError`，`tag(用途, 值)` 计算指纹。用途为 `sso.key`、`sso.ticket`、`ip`，加密结果需要能直接放入网址 |
| `safety` | `limiter(次数, 秒数)` 返回限频器，其 `hit(谁)` 返回是否允许 |

- 有则使用：站点的 `people` 能力，**有多个账号的站点必须提供**。发授权码和换取身份证明时，用 `person(db, 编号)` 和 `people(db, 编号们)` 确认账号存在且未停用，再用 `can` 检查权限。站点没有实现 `person` 时，改用 `who_can(db, 权限)` 检查权限，同样严格。没有它时只有编号为 1 的账号可以使用，其他账号一律拒绝。
- 提供给其他插件：能力 `sso`。`new_key(db)` 立即更换签名密钥，不提交事务；`issuer` 为发行方。
- 不连接外部服务。

## 设置

| 键 | 名称 | 默认 | 说明 |
|---|---|---|---|
| `sso_origin` | 后台地址 | 空 | 例如 `https://admin.example.com`，末尾不带斜杠。**设置后不能修改** |
| `sso_apps` | 单点登录应用 | 空 | JSON，写法见[安装和开关](#安装和开关)。包含密钥，加密保存。留空则停用 |
| `sso_owner` | 站长名称 | 空 | 写入身份证明的 `name`，只用于编号为 1 的账号。留空则使用该账号的名称，站点没有 `people` 时为“站长”。其他账号始终使用自己的名称 |
| `sso_localhost` | 允许本机回调地址 | 关 | 仅供本机调试时启用，启用后才能使用 `http://localhost` |
| `sso_key_days` | 签名密钥轮换周期 | `0` | 0 到 3650 天，0 表示不自动轮换，少于 7 天按 7 天计算。旧密钥继续公布一天，各应用会自动获取新密钥 |

## 权限

| 权限 | 名称 | 可以做什么 |
|---|---|---|
| `sso:use` | 使用单点登录 | 以自己的身份进入已登记的应用 |
| `sso:read` | 查看单点登录应用 | 查看已登记的应用和最近一次登录的时间 |

只有一个账号的站点，`Host.can` 固定返回 `True` 时无需设置。

停用账号、收回权限或退出登录后：

| 已经发出的 | 何时失效 |
|---|---|
| 新的登录 | 立即拒绝 |
| 尚未使用的授权码 | 立即失效，恢复权限后也不能再用 |
| 已经换到的身份证明 | 最多 5 分钟后过期，只用于登录 |
| 应用自己的登录状态 | 不受影响，由应用决定 |

本插件不发刷新令牌，也没有查询用户信息的接口，因此没有其他需要收回的凭据。

## 接口

| 接口 | 谁能调 | 做什么 |
| --- | --- | --- |
| `GET /v1/sso/.well-known/openid-configuration` | 公开，标准的配置文件，供应用获取其他地址 | 返回 OpenID Connect 的配置 |
| `GET /v1/sso/keys` | 公开，只包含公钥，供应用验证身份证明 | 返回签名密钥的公开部分 |
| `GET /v1/sso/authorize` | 公开，由其他应用跳转而来。只核对应用和回调地址，然后转到管理页面，登录后才继续 | 登录的入口。应用未登记或回调地址不正确时停止，不跳转 |
| `POST /admin/sso/continue` | `sso:use` | 登录后继续，返回需要跳转的地址。应用要求重新验证时返回 428，无法确认账号或权限时返回 403 |
| `POST /v1/sso/token` | 公开，由应用的服务器调用，凭密钥、授权码和 PKCE | 用授权码换取身份证明 |
| `GET /admin/sso` | `sso:read` | 列出已登记的应用，只返回名称、域名和最近一次登录 |

## 数据表

| 表 | 存什么 | 有没有个人信息 |
|---|---|---|
| `sso_keys` | 签名密钥，已加密。更换后旧密钥继续公布一天 | 没有 |
| `sso_used` | 每个应用最近一次登录成功的时间 | 最近一次有人登录的时间，不记录是谁 |
| `sso_codes` | 已发出、尚未使用的授权码，只保存指纹 | 账号的编号，用后删除，未使用的由每天的清理删除 |

## 停用和移除

清空 `sso_apps` 后停用，各应用现有的登录状态不受影响，只是无法再通过本站登录。停用前确认每个应用都有其他登录方式。

不再使用时，删除三张 `sso_` 开头的表。重新安装后使用新的签名密钥，各应用会自动获取。

## 升级记录

### 0.2.10

各版本的更新内容、升级方法和能否回退，见 [CHANGELOG.md](CHANGELOG.md)。

## 开发

```bash
pip install vendor/*.whl
pip install --find-links vendor -e '.[dev]'
pytest && (cd web && node --test)
```

[测试方法](https://github.com/eavekit/eavekit/blob/main/docs/test-a-plugin.md) · [发版方法](https://github.com/eavekit/eavekit/blob/main/docs/release.md)

## 许可证

[Apache-2.0](LICENSE)
