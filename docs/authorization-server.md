# 内置授权服务器

本服务可在进程内使用 Spring Security 7 的授权服务器（原 Spring Authorization Server，已并入
Spring Security）签发 OAuth 2.0 / OIDC token，替代 Hydra。由 `iam.authorization-server.enabled`
开启，**默认关闭**。原 Hydra 方案存档于 `archive/hydra` 分支。迁移决策与技术验证见
wiki《独立 IAM 草案》“决策：以 Spring Authorization Server 替换 Hydra”。

## 配置

```yaml
iam:
  authorization-server:
    enabled: true
    issuer: https://auth.example.test
    signing-keys:                  # 由基础设施提供；首个签名，其余仅发布公钥
      - file:/run/secrets/iam/signing-key-2026-10.pem
      - file:/run/secrets/iam/signing-key-2026-07.pem
    cleanup-interval: PT1H         # 过期授权与已过期的轮换记录清理间隔（默认 1 小时）
    retired-refresh-token-grace: 30s  # 已轮换的 refresh token 在此时间内再次出现只拒绝（默认 30 秒），见下文
    resources:                     # RFC 8707 可请求的资源（默认空：任何 resource 参数都被拒绝）
      - https://mcp.example.test/mcp
    client-id-metadata-documents:  # 已废弃：启动时登记一次，改经管理 API 登记（见下文 CIMD）
      - https://client.example.test/oauth/client.json
```

同时需要启用 AD 与 WebAuthn（`iam.ad.*`、`iam.webauthn.*`）及 PostgreSQL；授权服务器的表由
Flyway `V2__authorization_server.sql`、`V7__retired_refresh_tokens.sql`、`V8__retired_refresh_token_expiry.sql` 与 `V9__client_id_metadata_documents.sql` 创建（未开启时表为空，不影响其他模式）。

### 签名密钥

- PKCS#8 PEM RSA 私钥（`-----BEGIN PRIVATE KEY-----`），至少 2048 位；本服务不生成也不存储密钥。
  缺失、格式不符或过短时拒绝启动。生成：`openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048`。
- 首个密钥签名，全部密钥在 `/oauth2/jwks` 发布公钥。`kid` 为 RFC 7638 指纹，重启不变。
- 轮换：把新密钥放到列表首位并部署；等旧密钥签发的 token（含 ID token）全部过期后移除旧密钥。

## 认证要求

授权端点要求十分钟内的 AD 密码与 passkey 两个因素，仅密码不能取得授权码。两层保护：

1. `/oauth2/authorize` 的访问规则要求完整 MFA，缺因素时转到对应页面；完成后经 Spring Security
   保存的请求恢复原授权请求（passkey 登录响应的 `redirectUrl`）。框架的授权端点过滤器位于
   访问规则之后。
2. 端点内的 `MfaGate` 位于框架 provider 之前，作为第二道检查。

`prompt=none` 不允许交互，访问规则放行此类请求；MFA 不完整的主体在请求转换阶段即转为匿名，
由框架在校验客户端与 `redirect_uri` 之后返回 `login_required`。此时 `MfaGate` 是唯一检查，
若仍见到带认证但缺因素的主体则失败即拒绝。注意：在 `ProviderManager` 中的 provider 抛出普通
`AuthenticationException` 时，会用原请求继续尝试下一个 provider，因此不能在 gate 内调用框架
provider 再抛错。同一原因，作为独立 provider 排在框架 provider 之前、以抛错拒绝的检查不起作用：框架
provider 照样签发。这类检查（`RefreshPolicy`、`DeviceLoginEnabled`、`DeviceMfaGate`）都由 `Guarded`
包在框架 provider 外面，拒绝即为最终结果，由端点级测试验证。

`prompt=login` 与 `max_age`：框架不处理。`Reauthentication` 过滤器在会话中按请求记录要求重新
认证的时刻并清除当前认证（会话、保存的请求与标记保留）；之后签发的因素满足要求，ID token 的
`auth_time`（最近因素时间）随之更新。

## 单点登录时长

一次登录（密码加任一两步验证）在 `iam.signin.sso.lifetime`（默认 12 小时，从因素签发时起算）内可以直接进入其他
应用，包括授权确认页与 device 授权；会话闲置超时跟随这个值。账户页和 `/signin/complete` 仍要求 10 分钟内的因素，
要求更强认证的 RP 用 `max_age` 或 `prompt=login`。

时长以小时计，所以登录状态要能随时撤销：

- 每次授权都按 `objectGUID` 复核账号（`ActiveAccount`）：在 AD 中被禁用或删除，或者 `pwdLastSet` 晚于本次密码登录
  （改了密码，或被要求下次登录时改密码），都视为密码因素过期，浏览器回到 `/signin`，重新登录后继续原来的授权请求，
  禁用的账号则登录不了。AD 不可达时同样处理，与 refresh 一致。比较时容许 1 分钟时钟偏差。
- 用户在账户页删除 Passkey 或验证器 App 后，本人的其他会话全部结束，当前会话保留；管理员重置两步验证结束
  该用户的全部会话。两种情况都同时删除该用户的全部授权记录（`oauth2_authorization`），refresh token 随之失效；
  记住的同意保留，应用可从剩下的会话重新登录而不再询问（`CredentialRegistration.endSignIns`，按 principal name 删除）。
- 应用仍持有已删除授权的 ID token。用它发起 RP-Initiated Logout（`/connect/logout`）时，浏览器若已无登录用户，
  就没有可退出的会话，直接回到 `/signin`；仍有登录用户时照框架返回 400，无法核实的 `id_token_hint` 不结束会话。
- 已签发的 access token 到期前仍然有效，refresh 照常按 AD 状态复核。

## Token 与策略

- `redirect_uri` 按登记值精确匹配，只有端口例外（RFC 9700 2.1）：框架对 `127.0.0.1`、`[::1]` 等回环 IP 接受任意端口；
  本服务另外对 `http://localhost` 接受任意端口，但仅当登记的 URI 不带端口（`redirectUri`）。Claude Code 的 CIMD 文档
  登记 `http://localhost/callback`，实际回调在临时端口上。登记时写了端口的仍按原样精确匹配。
- 公开客户端回到非 https 的回调（回环地址）时，身份无法证明（RFC 8252 8.6）：本机任何程序都能在该地址上监听并使用
  它的 `client_id`。这类请求每次都显示确认页，只请求 `openid` 或此前已同意过也一样；`prompt=none` 得到
  `consent_required`（`PublicClients.identityUnproven`）。回到 https 回调的请求沿用此前的同意。登记时关闭确认页的
  客户端不受影响；客户端管理 API 与 CIMD 登记的客户端一律开启确认页。
- `sub` 由本服务签发：账号首次登录时生成随机 UUID，存在 `subjects` 表，之后不变、不复用。账号
  （目录 authority + 目录内不可变 ID，如 AD objectGUID）只是关联到它，所以改名不变；不在 AD 的账号、
  以及将来离开 AD，都沿用同一个 subject。从旧 issuer 迁移来的 subject 在迁移时作为普通行插入一次。
- `profile`、`email`、`groups` 按授予的 scope 释放（ID token 与 UserInfo）；`groups` 同时进入 access token。
- `offline_access`：客户端须登记 `refresh_token` 授权类型。框架默认**复用** refresh token，客户端须设置
  `reuseRefreshTokens(false)` 以轮换。只有授权包含 `offline_access` 时才签发 refresh token（OIDC Core 11），授权码与
  device 流程相同（`OfflineAccess`）；框架原本对登记了 refresh 授权类型的客户端一律签发。
- 授权码、refresh token 与 device code 各只兑换一次：token 请求在一个事务内先锁定持有该凭据的授权记录
  （`SingleUseGrants`），同时到达的其余请求等前者提交后再判断，得到 `invalid_grant`（device code 为 `access_denied`）。
  授权码被再次使用时，框架撤销用它签发的 token（RFC 6749 4.1.2）。
- refresh token 重用检测（RFC 9700 4.14.2）：轮换掉的 refresh token 以 SHA-256 记入 `retired_refresh_tokens`，
  与轮换在同一事务内写入，连同被轮换 token 原本的过期时间。该时间一过，`ExpiredAuthorizations` 就删除这条记录
  （过期的 token 本来就会被拒绝，留着不再能发现什么），所以长期不断轮换的授权不会无限积累；授权删除时也随之级联删除
  （含过期清理与撤销）。它在轮换后
  `retired-refresh-token-grace`（默认 30 秒）内再次出现时只被拒绝（`invalid_grant`），授权照常：共用一份 token
  缓存的多个进程（如 kubelogin）同时 refresh 时，除一个外都会带着刚被轮换掉的 token。超过该时间再出现则删除
  整个授权，当前的 refresh token 与 access token 一并失效，该请求同样得到 `invalid_grant`，并在
  `iam.audit.tokens` 记一条 WARN 审计日志（授权 ID、授权所属与提交 token 的客户端、账号、地址，不含 token，见
  [AD 登录](ad-login.md#安全审计日志)）。对公开与机密客户端相同；用哪个客户端的凭据提交都会撤销，因为持有已轮换的
  token 本身就说明它已泄露，只在所属客户端提交时才撤销反而会放过拿不到该客户端凭据的持有者。
- refresh 前重新检查账号仍有 subject，且仍在 AD 中、未被禁用（以服务账号按 `objectGUID` 查询），并且 `pwdLastSet`
  不晚于签发该授权的那次登录（与 `ActiveAccount` 同一判断，容许 1 分钟时钟偏差）；删除 subject 行、在 AD 中禁用或
  删除账号、登录后改了密码，都立即拒绝续期（`invalid_grant`）。AD 不可达时返回 `server_error`，grant 保留。
  token 中的组仍是登录时的快照，refresh 不更新。
- device 授权（RFC 8628，客户端登记 `deviceAuthorization`）：`verification_uri` 是 `/signin/device`。未完成两步验证的访问者
  先去登录，登录后带着代码回到该页；代码交给框架的 `/oauth2/device_verification`，授权确认页与授权码流程共用
  （表单改为提交到 device 端点）。结果回到 `/signin/device?result=done|invalid|denied`。
  - 每次 device 授权都要用户在确认页确认（RFC 8628 5.4），不论客户端的 `requireAuthorizationConsent` 和此前的同意；
    输入代码本身不批准任何东西。确认页的决定与授权码流程一致：只有「允许」算批准，拒绝不授予任何 scope，并撤回此前的同意。
  - 框架拒绝 device 请求里的 `openid`；OIDC 客户端（如 Incus）会带上它，OIDC 与 RFC 8628 都不禁止。先去掉 `openid`
    交给框架校验与签发，再把它放回请求的 scope：确认页显示它，access token 带上它（userinfo 需要）。仍不签发 ID token。
  - device 验证端点在因素不足时不会把请求交还登录流程（会当作成功），所以这里因素不足即拒绝（`access_denied`）；
    正常路径由 `/signin/device` 先完成登录。
- 框架默认对所有客户端强制 PKCE；不发送 PKCE 的旧 RP 由客户端管理 API 的 `pkceRequired: false` 关闭（见[客户端管理](client-management.md)）。
- `request` 参数返回 `request_not_supported`；`request_uri` 按 PAR 处理，未知引用 400 且不跳转。
  discovery 声明支持的 scope、claims，并明确不支持 request、request_uri、claims 参数。RFC 8414 元数据与 OIDC discovery
  的 scope、`none` 等公共部分由同一处生成，MCP 与 CIMD 客户端读的是前者。
- 授权响应（成功与错误）都带 `iss`（RFC 9207，`IssuerIdentification`），两份 discovery 都声明
  `authorization_response_iss_parameter_supported`。框架自带的响应处理不带 `iss`，因此由本服务替换。
- 授权记录 token 列使用 hash 索引；`ExpiredAuthorizations` 定时删除所有 token 均已过期的记录，
  等待 consent 的记录保留；同一任务也删除已过期的轮换记录（`retired_refresh_tokens.expires_at`）。
- 框架读取授权与同意记录时，会在映射行的过程中再查一次登记的客户端。这些读写都放在事务里（`OneConnection`），
  内层查询复用事务持有的连接，单个请求同一时刻只占用一个连接池连接。

## 资源指示（RFC 8707）

MCP 客户端在授权请求和 token 请求里都带 `resource`（MCP 服务器的 URL），要求 access token 只用于该服务器
（`ResourceIndicators`）。

- 只接受 `resources` 中配置的资源，一次请求只能带一个（RFC 8707 第 3 节鼓励单一资源，并允许拒绝多个）；未配置、
  格式不对或多于一个都返回 `invalid_target`。scheme 与 host 不区分大小写，其余按原文比较；`aud` 用配置里的写法。
  配置值不得含逗号（同意记录的 authority 以逗号拼接存储）。
- 带 `resource` 时 access token 的 `aud` 只有该资源，不再含 client_id 和客户端登记的 `audiences`；ID token 不变。
  不带时行为不变。
- token 请求（`authorization_code`、`refresh_token`）可以省略 `resource`（沿用授权时的资源），或者重复授权时的资源；
  换成别的资源返回 `invalid_target`。资源从配置中删掉后，已有授权的 refresh 也返回 `invalid_target`。
- 其他授权方式（device、client_credentials）不支持 `resource`，带了就返回 `invalid_target`，不会默默签发别的 `aud`。
  token exchange 的 `resource` 仍按框架处理。
- 同意记录按客户端、资源与 scope 三者区分（draft-ietf-oauth-client-id-metadata-document 10.12）：对新资源、或对某资源
  尚未同意过的 scope，都会再次显示确认页，确认页列出资源。只带 `resource` 不带 scope 的请求（MCP 客户端可能如此）同样可以批准。
  此前按「客户端加资源」记下的同意，在带 scope 的请求上会再询问一次。

## Client ID Metadata Document（CIMD）

客户端以 https URL 作为 `client_id`，元数据是该 URL 上的 JSON 文档（draft-ietf-oauth-client-id-metadata-document-03，
`ClientIdMetadataDocuments`）。MCP 客户端用这种方式免注册接入。

- 信任策略是精确 URL 白名单，由管理员经 `/api/iam/metadata-document-clients` 登记（[客户端管理](client-management.md)），
  存在 `client_id_metadata_documents` 表：未登记或已禁用的 URL 不会去取，视为未知客户端。登记时按草案第 3 节校验
  （https、路径不为空或 `/`、无 userinfo、点段和 fragment），且不超过 100 个字符（`client_id` 列宽），且不能等于 issuer
  或某个资源（10.1）。有启用的登记时两份 discovery 都声明 `client_id_metadata_document_supported`（每次请求时判断）。
  旧的部署配置 `client-id-metadata-documents` 已废弃，启动时登记一次。
- 只支持公开客户端：文档必须允许 `none`（未声明认证方式时按 `none`）；声明共享密钥类方法、带 `client_secret`、
  同时有 `jwks` 与 `jwks_uri` 的文档被拒绝。授权方式取 `authorization_code`（必需）与 `refresh_token` 的交集；
  `redirect_uris` 必须是 https 或回环地址上的 http，不含 userinfo 与逗号（框架以逗号拼接存储）；scope 取登记的 scopes 与
  permissions，再与文档 `scope` 求交（未声明则不收窄），每次查找时计算，改登记立即生效。
  超出存储列宽的文档（`client_name` 超过 200 个字符，`redirect_uris` 以逗号拼接后超过 1000 个字符）视为无效。
  与其他公开客户端一样强制 PKCE、显示确认页（回环回调每次都显示，见上文）、轮换 refresh token。
- 文档存为普通的已登记客户端（`settings.client.iam.client-id-metadata-document`），授权记录按 id 加载它；客户端管理
  API 看不到这类客户端。同一 `client_id` 若已通过其他方式登记，以已登记的为准（9.2）。
- 取文档：GET 并要求 JSON，不跟随重定向，不带 cookie，不走代理，最多 5 KiB，整个交换（连接、响应头与响应体）
  5 秒内完成（`BoundedGet`）；目标地址不能是特殊用途地址（RFC 6890 与 IANA 登记，含私网与回环，10.7；IPv4 映射的
  IPv6 地址按其中的 IPv4 地址判断，已弃用的 IPv4 兼容地址 `::/96` 与站点本地 `fec0::/10` 一律拒绝）。缓存按 `Cache-Control` 的
  `max-age`，限制在 5 分钟到 24 小时，未给出时 1 小时。
  过期后重取：网络错误、超时、5xx/429 算暂时失败，保留已存的文档，但最多比缓存期多用 24 小时，之后视为未知客户端；
  其余失败（client_id 不符、格式或策略不符、其他状态码）即视为未知客户端，授权端点返回 400 且不重定向，refresh 返回
  `invalid_client`。每次失败记一条 WARN 日志。首次获取就暂时失败时同样返回 `invalid_client`，而非草案建议的 503。
- 查询来自未认证的请求，所以同一 URL 同一时刻只有一个请求去取（`SingleFlight`），其余请求有已存文档时直接用它，没有时
  等这一次的结果；任何失败后 1 分钟内不再去取，期间沿用上次的结论。暂停时间随文档存入数据库，各副本共用；尚无已存文档的
  URL 由各副本各自记。
- 已知限制：校验地址时解析一次域名，HTTP 客户端连接时再解析一次，期间 DNS 变化（rebinding）可绕过地址检查；白名单
  只含运维选定的 URL，风险限于这些主机。
- 确认页另外显示文档所在的主机（10.6）：`client_name` 由客户端自述，主机名不是。

## 尚未实现

- 授权确认页为本服务页面 `/signin/consent`（`ConsentController`，要求完整 MFA），以白话列出请求的权限，「允许」提交
  `decision=allow` 与全部请求的 scope，拒绝两者都不提交；只有 `decision=allow` 算批准（`ConsentDecision`），不再从 scope
  是否为空推断，因为只带 `resource` 的请求没有 scope。拒绝一律得到 `access_denied` 并撤回该客户端此前的同意：
  框架会把此前同意过的 scope 补回并照常签发授权码（`denialRevokes` 阻止）。其 CSP 的 `form-action` 额外放行该客户端回调
  的 origin：浏览器对表单提交后的跨域重定向同样执行 `form-action`，否则「允许」后无法回到应用。回环回调（`localhost`、
  `127.0.0.1`、`[::1]`）可用任意端口，放行为 `scheme://host:*`；CSP 中不带端口的来源只匹配默认端口。
- 前/后通道注销（框架仅支持 RP-Initiated Logout）。
- `acr`、`claims` 请求参数、userinfo 请求体携带 access token。
- `profile`/`email` 声明目前放在 ID token；OIDC Core 5.4 建议签发 access token 时经 userinfo 返回（一致性测试为警告）。

## 验证

- JVM：`AuthorizationServerIntegrationTests`（MFA、prompt/max_age、request object、discovery、
  密钥与清理）、`RefreshPolicyTests`、`SigningKeysTests`。
- 浏览器：`authorizationServerBrowserFixture` + `authorization-server.spec.ts`（真实虚拟认证器）。
- OpenID 一致性测试（release-v5.3.1，Basic OP，discovery + static client，2026-10-02）：1733 条件通过、
  0 失败、6 警告；`prompt=login`、`max_age=1`、非法 redirect_uri 等模块按套件要求待人工截图审查。
- Native 的过程见 [Native 验证](native-validation.md)。一致性测试套件自带的
  HtmlUnit 无法执行 ES module 登录页或 WebAuthn，用 `frontend/tests/conformance/driver.mjs`
  （Playwright）驱动其浏览器步骤，配合 `conformanceFixture`。
- 一致性测试已自动化：`scripts/conformance`（套件 release-v5.3.1，Basic OP、Config OP、
  RP-Initiated Logout OP，以及 client_secret_post 的综合计划），由 `.github/workflows/conformance.yml` 手动在 GitHub 托管 runner 上运行，结果（套件导出、日志）作为 artifact 保留。
  已接受的警告与跳过及其原因见 `frontend/tests/conformance/expected-{failures,skips}.json`，其余任何失败、
  警告、跳过，以及列表中不再出现的条目都会使任务失败。需截图的模块（错误页、`prompt=login` 等）由驱动上传截图，
  结果为 REVIEW，仍需人工查看。
