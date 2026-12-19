# OAuth2/OIDC 客户端管理

本服务通过受限 API 管理内置授权服务器（见[内置授权服务器](authorization-server.md)）中的第一方
confidential authorization-code 客户端。领域层定义 `ClientRepository`，基础设施的 `RegisteredClients`
基于框架的 `RegisteredClientRepository`（JDBC）实现。API 是主要交付物（为 IaC 等自动化准备）；
`/console` 管理界面只是调用同一 API 的前端应用。只在 `iam.authorization-server.enabled` 时提供。

接口定义见 [openapi.yaml](openapi.yaml)（手写；`AuthorizationServerIntegrationTests` 校验它与代码映射的路由完全一致，
增删接口须同时改它）。

## 鉴权：可信客户端 + audience + groups

`/api/iam/**` 是普通 resource server，只接受本服务签发的 access token（以自身签名密钥验证）：

1. **可信客户端**：token 的 `client_id`（RFC 9068，只有 access token 有）须是 `/console`，或部署配置
   `iam.clients.admin-clients` 列出的客户端。管理员登录其他应用时，那个应用拿到的 token 一律被拒绝，
   不管它登记了什么 audience。名单只来自部署配置，本 API 管理的数据改不了它。原因见
   [ADR：管理 API 只认可信客户端](adr-management-api-callers.md)。
2. **audience**：token 的 `aud` 须含 `iam-login`。客户端可获得的额外 audience 登记在客户端设置
   `settings.client.iam.audiences` 中，由 token 定制器写入。audience 只说明 token 签给谁，不决定谁能管理：
   任何客户端都可以登记它，所以它单独不够。
3. **groups**：客户端申请 `groups` scope 时，用户的直接 AD 组名进入 access token。API 要求其中有
   `iam.clients.admin-groups` 之一。

4. **机器（IaC）**：也可用 SPIFFE JWT-SVID 调用。token 须由配置的 SPIRE OIDC issuer 签发（按其 JWKS 验签）、
   `aud` 含 `iam-login`、未过期，且 `sub`（SPIFFE ID）在 `iam.clients.spiffe.admin-ids` 中精确列出；groups 不参与。
   按 token 的 `iss` 选择验证方式，其他 issuer 一律拒绝。未配置 issuer 时不接受 JWT-SVID。

5. **按用户名查用户（只读）**：`GET /api/iam/users` 另外接受本服务签发、`aud` 含 `iam-login`、scope 含
   `iam.users.read` 的 token，不要求管理员。这个 scope 只开放这一个接口，拿它调其他管理接口一律 403。

## 权限（permissions）

客户端在本服务自身 API 上能做什么，由登记时的 `permissions` 字段决定，登录客户端和机器客户端都有，存在数据库里
（作为该客户端登记的 scope）。目前只有一种：

| 权限 | 允许 |
|---|---|
| `iam.users.read` | `GET /api/iam/users`：按用户名查账号及其 `sub` |

- 权限名就是 token 里对应的 scope。`iam.` 开头的 scope 留给权限，写在 `scopes` 里会被拒绝（400），只能经
  `permissions` 获得；未知的权限名同样 400。
- 客户端只能申请自己登记过的 scope，这一点由框架在每种 grant 上检查，未登记的返回 `invalid_scope`。
- 登录客户端持有权限时，用户在同意页上看到这一项，签给该客户端的用户 token 也带上它；机器客户端用自己的身份
  （`client_credentials`）申请。
- 管理员权限不走这里：它只来自部署配置（`admin-clients`、`spiffe.admin-ids`）。权限可以作为数据分配，是因为
  每一项都不超出分配它的管理员已有的权限；见 [ADR](adr-management-api-callers.md)。

浏览器 session、cookie 与 CSRF 都不是 API 凭据。匿名、token 无效返回 401；客户端不可信、audience
不符或不是管理员返回 403。

```yaml
iam:
  clients:
    admin-groups:
      - Domain Admins
    console-client-id: iam-console   # 默认值；始终可信
    admin-clients: []                # 默认空；除控制台外，人经由它们管理客户端的其他入口（client_id）
    spiffe:                          # 可选；机器调用方
      issuer: https://spire-oidc.lab.ddupan.top
      jwk-set-uri: https://spire-oidc.lab.ddupan.top/keys
      admin-ids:
        - spiffe://ddupan.top/ci/panxiao81/homelab-infra/terraform-apply
```

按组名匹配，与下游应用看到的 `groups` 一致；组名取 memberOf DN 的 CN，只含直接组。同一用户若有
两个同名直接组，登录直接失败；他处的同名组需要 AD 建组权限才能伪造。组成员是登录时的快照，移出
管理组后最长在 access token 有效期内仍可调用。以后新增人工入口（如管理员 CLI），把它的 `client_id`
加进 `admin-clients` 即可，API 行为不变。

## 接口

| 方法与路径 | 行为 |
| --- | --- |
| GET `/api/iam/clients?page=0&size=20` | 受管理客户端列表，size 1–100 |
| POST `/api/iam/clients` | 创建，201 返回 `{client, secret}`，密钥仅此次返回 |
| GET `/api/iam/clients/{id}` | 查询，不返回密钥 |
| PUT `/api/iam/clients/{id}` | 替换可管理字段，保留现有密钥 |
| DELETE `/api/iam/clients/{id}` | 删除，204；该客户端的授权记录与 consent 一并删除 |
| POST `/api/iam/clients/{id}/secret` | 轮换，200 返回 `{secret}`，**旧密钥立即失效** |

输入无效 400，不存在 404，ID 冲突或非本 API 管理的客户端（如 `/console` 的 public 客户端）409。
含密钥的响应带 `Cache-Control: no-store`。成功变更记录 action、client ID 和 token 的 subject，不记录密钥。

```json
{
  "id": "example-app",
  "name": "示例应用",
  "redirectUris": ["https://app.example.test/oidc/callback"],
  "scopes": ["openid", "profile", "email", "groups", "offline_access"],
  "postLogoutRedirectUris": ["https://app.example.test/logged-out"],
  "loginEnabled": true,
  "pkceRequired": true,
  "publicClient": false,
  "deviceAuthorization": false,
  "audiences": []
}
```

- 回调必须 HTTPS（隔离开发允许 loopback HTTP），不允许通配符、逗号（框架以逗号拼接存储）、fragment 或 URL 用户信息。
- 固定 `authorization_code`。refresh token 每次使用都轮换。
- `tokenEndpointAuthMethod`（可选）：confidential 客户端在 token 端点出示 secret 的方式，即 RFC 7591 的
  `token_endpoint_auth_method`，每个客户端只登记一种。缺省（更新时也是）为 `client_secret_basic`（RFC 6749
  2.3.1 要求必须支持）；`client_secret_post` 只给发不了 Basic 的应用（如 Artifact Keeper），RFC 6749 不推荐
  客户端这样做。public 客户端固定为 `none`，填别的值 400；RFC 7591 的其他取值（如 `private_key_jwt`）暂不支持，
  同样 400。discovery 的 `token_endpoint_auth_methods_supported` 列的是服务端能力，不代表每个客户端都能用。
- `publicClient`（可选，默认 `false`）：不签发 secret，客户端认证方式为 `none`（CLI、浏览器应用）。此时
  `pkceRequired` 必须为 `true`；创建后不可改变（换类型即换客户端），也没有 secret 可轮换（409）。
  授权码由 PKCE 绑定；device 授权与 refresh 只凭 `client_id`。public 客户端同样拿到 refresh token
  （框架默认不发），以每次轮换代替发送方绑定（RFC 9700 4.14.2）。
- `deviceAuthorization`（可选，默认 `false`）：另外登记 device 授权类型（RFC 8628），给没有浏览器的客户端。
- `audiences`（可选）：access token 额外的 `aud`，给自己校验 audience 的资源（如 Incus）。最多 10 个，
  不可含逗号。
- 客户端不做按人准入：谁能做什么由资源按 token 里的身份与组自行决定。
- `pkceRequired` 必填，缺失 400。只为不能发送 PKCE 的 confidential 客户端关闭（Gitea 1.27 的 OIDC
  登录源既不发 PKCE 也不发 nonce，只有 `state`）；RFC 9700 2.1.1 允许 confidential 客户端如此，
  但授权码注入防护随之变弱，能发 PKCE 的应用一律保持开启。
- scope 可为任意符合 RFC 6749 的 scope-token（最多 50 个），必须含 `openid`；scope 不代表权限。
  含 `offline_access` 时一并登记 `refresh_token` 授权类型（OIDC Core 11），去掉时移除。
- `loginEnabled` 必填，缺失 400。`false` 时新的授权请求返回 `unauthorized_client`，refresh 也被拒绝；
  已签发的 access token 在有效期内仍可用。
- 框架不支持前/后通道注销，不提供相应字段。
- 密钥为 32 字节随机值，以 `{bcrypt}` 编码存储，明文只在创建与轮换时返回一次。

## Client ID Metadata Document 客户端

以 URL 为 `client_id`、元数据由该 URL 上的文档提供的公开客户端（MCP 客户端等，见
[授权服务器](authorization-server.md#client-id-metadata-documentcimd)）。只有经此 API 登记且启用的 URL 才会被抓取；
没登记的 URL 是未知客户端。控制台暂不提供页面。

| 方法与路径 | 行为 |
| --- | --- |
| GET `/api/iam/metadata-document-clients?page=0&size=20` | 登记列表，按 URL 排序 |
| GET `/api/iam/metadata-document-clients?url=…` | 该 URL 的登记，没有则 `[]` |
| POST `/api/iam/metadata-document-clients` | 登记，201；已登记 409 |
| PUT `/api/iam/metadata-document-clients?url=…` | 替换 scopes、permissions、enabled，200；未登记 404 |
| DELETE `/api/iam/metadata-document-clients?url=…` | 取消登记，204；抓到的文档、授权记录与 consent 一并删除 |

```json
{"url": "https://claude.ai/oauth/claude-code-client-metadata",
 "scopes": ["openid", "profile", "email", "groups", "offline_access"], "permissions": [], "enabled": true}
```

- URL 是 path 含斜杠的标识，所以放在查询参数里而不是路径段。须是 https、路径不为空或 `/`、无 userinfo、点段和
  fragment，最多 100 个字符，且不能等于 issuer 或某个资源（草案 10.1），否则 400。
- 客户端得到的 scope = 登记的 `scopes` 与 `permissions`，再与文档 `scope` 参数求交（文档没有该参数则不收窄）。
  每次查找客户端时重新计算，所以改小或禁用立即生效，不需要重新抓取文档；已签发的 token 不受影响。
- `enabled` 必填。`false` 时该客户端立即变为未知客户端：授权请求 400，refresh 返回 `invalid_client`。
- 部署配置 `iam.authorization-server.client-id-metadata-documents` 已废弃：启动时把其中尚未登记的 URL 以原有默认
  scope（`openid profile email groups offline_access`）登记一次，并打一条 WARN。经 API 登记后即可删除该配置；只删
  配置不会取消已有登记。

## `/console` 管理界面

`/console` 是本服务的普通 **public** OIDC 客户端（授权码 + PKCE，无 secret，scope `openid profile groups`，
audience `iam-login`），与授权端点同源，不需要 CORS。客户端在每次启动时按配置自动登记或更新
（回调 `<issuer>/console/callback`，注销后回跳 `<issuer>/signin`），无需带外引导。不显示授权确认页（第一方），
但仍要求完整 MFA。access token 只保存在内存中，刷新页面即重新授权；授权前的路径随 `state` 带回，
所以刷新或打开链接仍停在原页面（`/console/**` 都返回同一页面壳）。“退出”走 RP-initiated logout。

页面：客户端列表 → 详情（配置只读，应急操作：禁用/启用登录、轮换 secret、删除）→ 编辑；“新建（应急）”。
新建或轮换后的 secret 单独一页只显示一次，勾选“已保存”后才能离开。编辑以服务端的完整客户端为底，
表单未展示的字段原样保留。

`/` 重定向到 `/account`（未登录则先登录）。

## 用户：按用户名查 sub

Ayatori 角色绑定等以 `user:<sub>` 指代用户的地方，由调用方（如 Terraform provider）自己把用户名解析成 `sub`。
需 `iam.ad.enabled`；鉴权见上文第 5 条，管理员也可调用。

| 方法与路径 | 说明 |
|---|---|
| GET `/api/iam/users?username=alice` | 按 sAMAccountName 查 AD，返回 `[{sub, username, displayName, directory}]`；停用或不存在返回 `[]`，缺少 `username` 400 |

返回数组：每个目录权威各可能有一个同名账号。`sub` 与该账号 ID token 中的 `sub` 相同；没登录过的账号在查询时
分配，之后首次登录拿到的是同一个。`sub` 绑定在不可变的目录 id 上，提前分配不会让它落到别的账号上，因此新人
第一次登录前就能配好权限。不返回第二因素等管理信息。

机器客户端的登记示例（经 `/api/iam/machine-clients`）：

```json
{"id": "terraform-provider", "name": "Terraform provider", "spiffeId": "spiffe://ddupan.top/ci/terraform",
 "permissions": ["iam.users.read"], "audiences": ["iam-login"], "enabled": true}
```

调用方用 JWT-SVID 走 `client_credentials` 申请 `scope=iam.users.read`（[SPIFFE 客户端认证](spiffe-client-auth.md)）。

## 用户：两步验证重置

账号本身在 AD 中管理，控制台只处理两步验证。同一鉴权（`/api/iam/**`），另需 `iam.ad.enabled` 与
`iam.webauthn.enabled`：

| 方法与路径 | 说明 |
|---|---|
| GET `/api/iam/users/{username}` | 按 sAMAccountName 经只读服务账号查 AD，返回 `sub`、显示名与 Passkey、验证器 App；停用或不存在 404 |
| DELETE `/api/iam/users/{username}/second-factors` | 删除该账号全部 Passkey 与验证器，并删除其全部登录会话与授权记录，204 |

重置后用户下次输入密码即进入两步验证设置。已签发的 refresh token 随授权记录失效；access token 到期前仍有效。
记住的同意保留。
目录不可达 502。重置记录到 `iam.audit.users`（用户名、删除数量、操作者 subject）。

## 验证

`AuthorizationServerIntegrationTests` 覆盖 API 鉴权（无凭据、session、错误 audience、非管理员）、
`/console` 的真实授权码流程及其 token 的 audience、增删改查、轮换后新旧密钥、禁用后拒绝授权、
删除级联授权记录；`OidcClientTests` 覆盖输入校验；`authorization-server.spec.ts` 在浏览器中走完
`/console` 的登录与客户端增删、轮换，以及用户查找与两步验证重置。重置的鉴权、停用账号、过滤字符转义和会话
删除由 `AuthorizationServerIntegrationTests`、`AdUsersTests` 覆盖。按用户名查 `sub` 的端到端流程（JWT-SVID 换
token、查询、未登录用户的 `sub` 与登录后一致、只读 scope 调其他接口 403、登录客户端经用户同意持有权限、未登记
权限的客户端 `invalid_scope`、`scopes` 里写 `iam.*` 被拒）同样由 `AuthorizationServerIntegrationTests` 覆盖。
