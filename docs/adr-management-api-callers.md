# ADR：管理 API 只认可信客户端，audience 不决定管理权限

状态：已采纳（2026-12-04）。仓库还没有 ADR 目录和编号约定，与 [会话 ID 与令牌只存摘要](adr-credential-hashing.md) 一样暂放在 `docs/`。

## 背景

`/api/iam/**` 原先按两项判断人的调用：token 的 `aud` 含 `iam-login`，`groups` 里有管理组。

audience 说明的是「这个 token 签给哪个资源」，可以登记给任意客户端（客户端设置 `audiences` 本来就是为 Incus 这类资源准备的），并不说明调用方是谁。把管理权限挂在 audience 上，就等于让一项可以通过数据分配的属性来决定谁能管理。

这个 API 的合法调用方其实很明确：人通过 `/console`，机器通过 SPIFFE ID 白名单。机器那条路径本来就按调用方身份判断，人那条路径却没有。

## 决定

人的调用额外要求 token 的 `client_id`（RFC 9068 2.2，只有 access token 才有）在可信客户端集合里。这个集合包括：

- `/console`：始终可信。
- 部署配置 `iam.clients.admin-clients` 列出的客户端：默认为空。

audience 和管理组两项检查照旧保留。可信客户端名单只来自部署配置，不来自 API 管理的数据，因此有管理权限的人也无法通过 API 把管理权限分配给另一个应用。

目前只有控制台这一个人工入口，但这不一定永远成立（比如以后可能有管理员 CLI），所以做成可配置的名单，不写死成控制台一个。

## 考虑过的其他方案

- **拒绝把 `iam-login` 登记为 audience 或 `client_id`**：只能挡住一种填法，判断依据仍然是可以分配的数据。
- **控制台改用浏览器会话，API 不再接受本服务自己签发的 token**：能消除这一整类问题，并让第一方页面统一用会话认证（与 `/account` 一致）。但要重写控制台的认证流程、补上 CSRF 防护，还要推翻「控制台只是普通客户端」这一现有设计，成本明显更高。哪天要统一第一方页面时再考虑。

## 参照

Keycloak 的管理 REST API 原先也接受任何 access token，只要持有人有管理权限（CVE-2026-19688）。修复后要求 token 同时带上管理 API 的 audience 和专用的内置 scope `kc-admin-api`，这个 scope 默认只分配给它的内置管理客户端。理由同样是 audience 不够用。它的升级说明见 keycloak/keycloak 仓库 `docs/documentation/upgrading/topics/changes/changes-next-cve-2026-19688.adoc`。

两者的区别在于，Keycloak 的 scope 可以由管理员通过管理 API 分配给别的客户端；本服务的名单在部署配置里，API 改不了。

## 影响

- 新增人工入口时，要把它的 `client_id` 加进 `admin-clients` 并重新部署。
- 只有可信客户端申请的 token 才能调用管理 API。
- 这一原则只针对管理权限。客户端的其他权限（如只读的 `iam.users.read`）登记在客户端上、经 API 分配
  （[客户端管理](client-management.md)）：每一项都不超出分配它的管理员已有的权限，作为数据分配不会让管理员
  把自己没有的能力交给别的应用。新增权限时须守住这一点，能做管理操作的权限不得加入。
