<img src="docs/banner.svg" width="100%" alt="Single Sign-On: one key that opens several doors">

# Single Sign-On

[简体中文](README.md) | English

[![Version](https://img.shields.io/github/v/release/eavekit/eavekit-plugin-sso?label=Version)](https://github.com/eavekit/eavekit-plugin-sso/releases/latest)
[![Tests](https://img.shields.io/github/actions/workflow/status/eavekit/eavekit-plugin-sso/check.yml?event=pull_request&label=Tests)](https://github.com/eavekit/eavekit-plugin-sso/actions/workflows/check.yml)
[![Framework](https://img.shields.io/badge/dynamic/regex?url=https%3A%2F%2Fraw.githubusercontent.com%2Feavekit%2Feavekit-plugin-sso%2Fmain%2Fpyproject.toml&search=eavekit%3E%3D%28%5B0-9.%5D%2B%29&replace=%E2%89%A5%20$1&label=Framework&color=blue)](https://github.com/eavekit/eavekit/releases)
[![Python](https://img.shields.io/python/required-version-toml?tomlFilePath=https%3A%2F%2Fraw.githubusercontent.com%2Feavekit%2Feavekit-plugin-sso%2Fmain%2Fpyproject.toml&label=Python)](https://www.python.org/downloads/)
[![License](https://img.shields.io/github/license/eavekit/eavekit-plugin-sso?label=License)](LICENSE)

Let several apps sign in with the accounts on your site.

## What it does

- Uses standard OpenID Connect. Apps that support it need only a few settings to connect, and people don't have to register their devices in each app.
- An app gets only a signed proof of identity: which account signed in, when and how.
- Supports several accounts. Everyone enters apps as themselves, and those without permission can't.
- Accepts only registered apps and callback addresses, and never redirects unless they match exactly.
- Shows when each app was last signed in to.
- Signing keys can be rotated automatically.
- Available in Simplified Chinese and English.

It doesn't:

- Give access to your site's data, or manage permissions and sign-ins inside the apps.
- Let apps register themselves. Only the owner can add them in settings.
- Sign people out everywhere. After you sign out here, disable an account or take away a permission, apps that are already signed in stay signed in, and have to be dealt with in the app.

**When Single Sign-On isn't running, people can't sign in to apps through it**, so keep another way to sign in to each app. For the sign-in flow and the reasons behind the design, see [docs/how-it-works.md](docs/how-it-works.md) (Chinese).

## Install and turn on

Requires protocol 0.1 and framework 0.1.32. Supports SQLite, PostgreSQL, MySQL and MariaDB. Creating the plugin takes no arguments.

```bash
pip install vendor/*.whl
```

```python
kit = Kit(Site(), [Login(), Sso()])
```

1. Fill in `sso_origin` and `sso_apps` to turn it on. While they're empty, all public routes return 404. Write it like this:

```json
[{"id": "notes", "name": "Notes", "secret": "random, at least 32 characters", "back": "https://notes.example.com/back"}]
```

   `id` may contain only lowercase letters, digits and hyphens. `back` is the callback address after signing in. It has to use https, and can be written as `["…", "…"]` to register several. A mistake causes an error at startup. A mistake made while running turns the plugin off and is explained in the log, without the secret.

2. In the app, fill in:

| Item | Value |
|---|---|
| Issuer | `https://admin-domain/v1/sso`. The other addresses are found automatically |
| Client ID and secret | The `id` and `secret` above |
| Scope | `openid profile` |
| PKCE | On, with `S256` |

3. Your sign-in page has to handle addresses that contain `#sso=something`: after signing in, submit that value to `POST /admin/sso/continue`, then redirect to the `to` it returns. The logic is in `web/index.js`.

On a site with Plugin Manager, install it from the admin panel and it's ready to use. To add the page yourself:

```js
import sso from 'eavekit-sso-web/page.js'
```

Put `sso(host)` in the `plugins` of `createKit`. Your site still has to handle sign-ins that come from other apps, as in step 3.

To stop using it, clear `sso_apps`, which takes effect right away without a restart. Or remove the plugin from the list and restart.

## Dependencies

- Install together with: [Login](https://github.com/eavekit/eavekit-plugin-login) 0.2.x or 0.3.x and [Safeguards](https://github.com/eavekit/eavekit-plugin-safety) 0.1.x. If your site provides `login`, `vault` and `safety` itself, say so in `site.toml`. Otherwise startup fails with an error that shows how to write it:

```toml
[replace]
"eavekit/eavekit-plugin-login" = "site"
"eavekit/eavekit-plugin-safety" = "site"
```

- Required: three capabilities, from the site or another plugin.

| Capability | Functions used |
|---|---|
| `login` | `session(request)` returns the sign-in for a request, with `id`, `verified` (in milliseconds) and `way`. `sessions(db, user)` returns the devices still signed in, only those of `user`, and is used to check whose sign-in it is and whether it has ended. The site's `host.user()` has to recognize users through it too |
| `vault` | `seal(purpose, text)` encrypts, `open(purpose, sealed)` decrypts and raises `ValueError` if it can't, and `tag(purpose, value)` calculates a fingerprint. The purposes are `sso.key`, `sso.ticket` and `ip`. Encrypted text has to be safe to put in a URL |
| `safety` | `limiter(count, seconds)` returns a rate limiter whose `hit(who)` says whether it's allowed |

- Used if present: the site's `people` capability, **which sites with more than one account must provide**. When it issues a code and exchanges it for a proof of identity, it uses `person(db, id)` and `people(db, ids)` to make sure the account exists and isn't disabled, and then `can` to check permission. If the site hasn't written `person`, it checks with `who_can(db, permission)` instead, which is just as strict. Without the capability, only the account with ID 1 can use it, and all others are refused.
- For other plugins: the `sso` capability. `new_key(db)` changes the signing key right away without committing the transaction, and `issuer` is the issuer.
- It doesn't connect to outside services.

## Settings

| Key | Name | Default | Description |
|---|---|---|---|
| `sso_origin` | Admin panel address | Empty | For example `https://admin.example.com`, with no slash at the end. **Can't be changed once set** |
| `sso_apps` | Single sign-on apps | Empty | JSON, written as in [Install and turn on](#install-and-turn-on). Contains secrets and is stored encrypted. Leave empty to turn this off |
| `sso_owner` | Owner's name | Empty | Goes into the proof of identity as `name`, only for the account with ID 1. If it's empty, that account's own name is used, or “站长” (“Owner”) if the site has no `people`. Other accounts always use their own names |
| `sso_localhost` | Allow localhost callbacks | Off | Only for testing on this machine. `http://localhost` works only when this is on |
| `sso_key_days` | Rotate signing keys every | `0` | 0 to 3650 days. 0 turns automatic rotation off, and fewer than 7 days counts as 7. The old key is still published for a day, and apps pick up the new one automatically |

## Permissions

| Permission | Name | What it allows |
|---|---|---|
| `sso:use` | Use single sign-on | Enter registered apps as themselves |
| `sso:read` | View single sign-on apps | See the registered apps and when each was last signed in to |

If your site has only one account and `Host.can` always returns `True`, there's nothing to set.

After an account is disabled, loses the permission or signs out:

| Already issued | When it stops working |
|---|---|
| New sign-ins | Refused right away |
| Codes not yet used | Invalid right away, and still invalid if the permission is given back |
| Proofs of identity already exchanged | Expire within 5 minutes at most, and are only used for signing in |
| The app's own sign-in | Not affected. That's up to the app |

This plugin issues no refresh tokens and has no route for looking up user information, so there are no other credentials to take back.

## API

| Route | Who can call it | What it does |
| --- | --- | --- |
| `GET /v1/sso/.well-known/openid-configuration` | Public. The standard configuration file, where apps find the other addresses | Returns the OpenID Connect configuration |
| `GET /v1/sso/keys` | Public. Contains only public keys, which apps use to check proofs of identity | Returns the public part of the signing keys |
| `GET /v1/sso/authorize` | Public. Other apps redirect here. It only checks the app and callback address, then goes to the admin page, and continues only after signing in | Where signing in starts. Stops without redirecting if the app isn't registered or the callback address is wrong |
| `POST /admin/sso/continue` | `sso:use` | Continues after signing in and returns the address to redirect to. Returns 428 if the app wants identity verified again, and 403 if the account or permission can't be confirmed |
| `POST /v1/sso/token` | Public. Called by the app's server with its secret, the code and PKCE | Exchanges the code for a proof of identity |
| `GET /admin/sso` | `sso:read` | Lists the registered apps with only their name, domain and last sign-in |

## Tables

| Table | What it stores | Personal data |
|---|---|---|
| `sso_keys` | Signing keys, encrypted. After a change, the old key is still published for a day | No |
| `sso_used` | When someone last signed in to each app | When someone last signed in, without saying who |
| `sso_codes` | Codes that were issued but not yet used, only as fingerprints | Account IDs. Deleted once used, and unused ones are deleted by the daily cleanup |

## Disable and remove

It stops once you clear `sso_apps`. People already signed in to apps aren't affected, but they can no longer sign in through your site. Before you do this, make sure every app has another way to sign in.

If you no longer need it, drop the three tables that start with `sso_`. If you install it again, it uses a new signing key, which apps pick up automatically.

## Upgrade notes

For what changed in each version, how to upgrade and whether you can roll back, see [CHANGELOG.md](CHANGELOG.md) (Chinese).

## Development

```bash
pip install vendor/*.whl
pip install --find-links vendor -e '.[dev]'
pytest && (cd web && node --test)
```

[Testing](https://github.com/eavekit/eavekit/blob/main/docs/en/test-a-plugin.md) · [Releasing](https://github.com/eavekit/eavekit/blob/main/docs/release.md) (Chinese)

## License

[Apache-2.0](LICENSE)
