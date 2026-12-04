# AD 第一因素接入

`/signin` 接收 AD 用户名（sAMAccountName）或本域 UPN，由 Spring Security 的
`ActiveDirectoryLdapAuthenticationProvider` 以用户身份执行 LDAPS bind，并用同一条连接查询该用户条目。
URL、base DN 与 JNDI 环境（忽略 referral、`objectGUID` 二进制、超时）取自 Boot 的 `spring.ldap.*`，
与 Boot 的 `ContextSource` 一致。登录本身不用服务账号，不写入 AD。

`User` 为领域模型。条目经 ODM 映射为 `AdUserEntry`（`AdUserDetailsMapper`，与其他读取共用
`AdEntryMapper` 的截断检查），再转换为 `User`；`AdUserEntry` 的 LDAP 注解不会进入领域对象。
外层 `DirectoryAuthenticationProvider` 负责登录限流和输入限制，并把结果收敛为只含密码因素的认证。

成功后重定向到 `/signin/mfa`，只显示目录账号；邮箱、组等资料在第二因素完成后的账户页显示。
**密码成功本身不是完整登录成功。** Spring Security 先保存仅含 `FACTOR_PASSWORD`
的认证结果；启用 [WebAuthn](webauthn.md) 后在此继续第二因素，否则停留在等待页面。
未实现的应用请求使用 `denyAll`。

## 目录和组语义

- AD 是身份和组权威。objectGUID 按 AD 混合字节序解析为标准 UUID，作为目录稳定键；
  不是 OIDC `sub`：`sub` 由授权服务器签发，objectGUID 只用来关联到它（见[内置授权服务器](authorization-server.md)）。
- 从 `memberOf` 读取直接成员关系，保留原始 DN；CN 保留大小写，不添加 `ROLE_`，
  不把 Spring 的 `FACTOR_PASSWORD` 当作组。结果排序，不做应用专用组改写。
- 此轮不展开嵌套组、不推导 primaryGroupID，也不宣称与 Authelia 的有效组集合完全一致。
  遇到 ranged memberOf 或不同 DN 同名 CN 拒绝映射，不静默丢组或合并不同主体。
- AD bind 执行密码及账号状态检查；框架把禁用、锁定、密码过期等 AD 子码转换为对应异常
  （`setConvertSubErrorCodesToExceptions`），页面统一显示为登录失败，不透露账号状态。
  搜索排除 computer 对象，只接受唯一用户条目和合法 objectGUID/sAMAccountName。
- 邮箱作为目录属性展示，不声称 `email_verified=true`。

## 启用

`iam.ad.enabled=true` 时才装配登录 Controller 与浏览器安全链（含 formLogin）。
未启用时入口由兜底安全链拒绝，匿名 GET 返回 401；不注册密码处理端点。

正常 JVM 构建：

```sh
IAM_DOCKER_USE_SUDO=1 scripts/gradle-in-docker test bootJar
```

Gradle 与 npm 缓存默认持久挂载，可用 `IAM_GRADLE_CACHE`、`IAM_NPM_CACHE` 指定目录。
日常迭代不必每轮跑 Native；新增 AD/JNDI/TLS 路径的原生验收留到阶段性验证。

运行时配置（非秘密）：

```yaml
iam:
  ad:
    enabled: true
    domain: ad.ddupan.top
spring:
  ldap:            # Boot 标准键；超时、referral、objectGUID 等默认值在应用自带的 application.yaml
    urls: ldaps://dc1.ad.ddupan.top:636
    base: DC=ad,DC=ddupan,DC=top
server:
  port: 18082
  ssl:
    enabled: true
    certificate: file:/run/iam/browser.crt
    certificate-private-key: file:/run/iam/browser.key
  servlet:
    session:
      cookie:
        secure: true
        same-site: lax
```

登录时用户以自身凭据 bind。Boot 自动配置的 `ContextSource`（`spring.ldap.*`）以只读服务账号
（`spring.ldap.username/password`，Samba AD 拒绝匿名查询）bind，用于用户不在场时读目录：`AdUsers`
（`UserRepository`）按 `objectGUID` 查找账号，改名后仍能找到；`userAccountControl` 含禁用位或条目已删除
时视为不存在。Boot 的 `LdapTemplate` 使用 `AdEntryMapper`，同样拒绝截断的 `memberOf`。整体
`/actuator/health` 含这条连接，因此也反映服务账号能否登录。

证书与私钥使用外部受管文件，不加入仓库。开发验收可使用本机的 Tailscale HTTPS 域名
及相应证书；用匹配证书的主机名打开，不能用 LAN IP 替代域名后跳过警告。
部署与证书自动续期归 homelab-infra，此轮本地运行不是生产部署。

LDAPS 使用默认 JSSE 信任库并执行服务端域名校验。Samba 当前证书由 OpenBao 内部 CA
签发，需把**公开 CA** 加入运行用 truststore，并通过 JVM 参数指定：

```sh
java -Djavax.net.ssl.trustStore=/run/iam/truststore \
  -Djavax.net.ssl.trustStorePassword=changeit -jar iam-login.jar
```

这里 truststore 仅含公开信任锚，口令不是目录密码。保留所需公共根证书；不得禁用
LDAP endpoint identification 或用信任所有证书的 socket factory。连接/读取超时为 3/5 秒。
AD 根范围查询可能返回 DomainDnsZones/ForestDnsZones 等分区 referral；配置为 ignore，
由仓储的 LdapTemplate 忽略 partial result，不使用 throw 打断用户查询，也不 follow 转发用户凭据。

浏览器安全链通过 Spring Security `redirectToHttps` 将明文请求重定向至 HTTPS，
重定向前不执行密码验证或退出。

## 登录限流与客户端地址

`SignInThrottle`（`iam.signin.throttle.*`，默认值见 `SignInThrottle.Properties`）在校验前先占用一次失败计数。
地址上限只拦截近期（`SignInThrottle.KNOWN_FOR`）未从该地址登录成功过的账号，常在该地址登录的人不会因同一出口的他人失败被挡住，
但各自的账号上限照常生效。IPv6 按 /64 计数。计数只在内存中，重启清零，仅适用于单副本。

地址取自 `HttpServletRequest.getRemoteAddr()`，是否采信转发头由部署决定，仓库不设默认值：

- Boot 未识别出云平台时不处理转发头；识别出 Kubernetes 等平台时
  `server.request.header.forwarded.strategy` 默认为 `native`，Tomcat `RemoteIpValve` 采信来自
  `server.tomcat.remoteip.internal-proxies` 的 `X-Forwarded-For`/`X-Forwarded-Proto`，其默认值是全部私网段。
- 经代理接入时须显式设置：`server.request.header.forwarded.strategy=native`，
  `server.tomcat.remoteip.internal-proxies` 只列实际转发到本服务的代理地址，并保证应用端口只有这些代理可达。
  代理须追加（或覆盖）真实客户端地址，`RemoteIpValve` 从右往左取第一个不受信的地址。
- 若代理地址不受信，所有用户共用代理地址；地址上限会拦住所有未在该地址登录过的账号。
- 直接终结 TLS、不经代理时设置 `server.request.header.forwarded.strategy=none`，不能公开一个信任任意
  forwarded header 的端口。

## 状态与操作

React 只渲染登录页面与待 MFA 页面，原生表单 POST 由 Spring Security `formLogin`
接收。`DirectoryAuthenticationProvider` 调用目录用例并返回不含密码的 principal 和
带签发时间的 `FACTOR_PASSWORD`；目录组只保留在身份快照中，不映射为本服务权限。
框架负责 CSRF、成功/失败跳转、SecurityContext 持久化、session ID 轮换以及 POST logout。
`/signin/restart` 是框架 logout 地址；不再维护 LoginTransaction 或另一份浏览器认证状态。

待 MFA 页通过框架的 `validDuration` 要求密码因素在十分钟内完成，过期后需要重新认证。
这不是完整登录会话的过期策略；签发 token 另须 passkey 因素（见 [WebAuthn](webauthn.md)）。
`/actuator/**` 使用独立无状态安全链：健康探针与 `/actuator/prometheus` 不要求认证，其余路径拒绝，
与人类登录流程互不共享认证状态。

移除原来事务内的两秒提交间隔；它不是有效的账号/IP 限流。此 PoC 仍仅供受控
LAN/Tailscale 验收，生产发布前需完善入口限流、审计与恢复策略。
页面禁止缓存，内联 JSON 转义 HTML 结束标记。错误页面只显示统一消息。

基础存活检查使用 `/actuator/health/liveness`。Boot 自动配置的 LDAP 健康项并未连接这里
按用户 bind 创建的仓储连接，不能把该项当作此认证路径的可用性验证。

## 安全审计日志

安全事件每条一行 INFO，写到 `iam.audit.*` logger，字段为 `key=value`：

- `iam.audit.signin`：密码、TOTP、passkey 各因素的 `outcome=success|failure|throttled|unavailable`，
  带用户名与客户端地址。来源是 Spring Security 的认证事件（`SecurityAudit`），同时计入
  Prometheus 计数器 `iam_signin_attempts_total{factor,outcome}`。
- `iam.audit.factors`：添加（`enroll`）与移除（`remove`）passkey 或验证器 App。
- `iam.audit.consent`：同意页的 `grant`/`deny`（含最终记住的 scope）、设备授权的 `approve-device`、
  账户页的 `revoke`（记录客户端注册的内部 id，即 `registered_client`）。
- `iam.audit.tokens`：refresh token 重用导致的撤销（`refresh-reuse action=revoke`），记录授权 ID、授权所属的
  `client`、提交该 token 的客户端 `presenter`、账号（`目录:账号 ID`，即授权记录的 principal name，不是用户名）与地址。这一条是 WARN：它意味着 token 已经泄露。
- `iam.audit.users`、`iam.audit.clients`：管理员重置两步验证与客户端变更（见
  [客户端管理](client-management.md)）。

日志只含用户名、client_id 或客户端注册 id、scope 与客户端地址；不含密码、验证码、token、密钥或 session ID。
失败时的用户名按提交原样记录，控制字符、空白与 `=` 替换为 `_`，并截断长度。

## 本轮验证边界

隔离测试使用真实 TLS、LDAP bind 和搜索，校验正确/错误密码、未知账号、AD 账号状态
子码、GUID 字节序、组名、错误 TLS 主机名、CSRF、HTTPS、会话轮换、因素过期和密码成功后
仍不能访问受保护应用入口。UnboundID 的 UPN bind 与 AD 子码由测试拦截器模拟，不能替代 Samba AD。
测试证书、私钥与账号全为虚构夹具，不用于实际部署。

2026-09-27：Spring Security 重构通过 18 项 JVM 测试和 `bootJar` 构建，覆盖
密码因素的保存与有效期、会话轮换、退出、未完成 MFA 的访问限制，以及监控安全链隔离。
此前 JVM 使用受信 CA 完成 Samba AD RootDSE 查询。
浏览器已检查登录表单渲染、真实 CSRF 原生 POST 和失败后清空密码；只使用在访问 AD 前
即拒绝的合成外域用户名，不尝试猜测人类密码。浏览器回归共 1 项通过，包含移动端布局。
复现：`IAM_AD_URL=https://验收域名:端口 npm --prefix frontend run test:browser -- ad-login.spec.ts`。
重构前，维护者已在 HTTPS 页面完成真实密码验证，成功到达待 MFA 页面，并反馈目录标识、邮箱与
六个直接所属组的查询结果。该验收覆盖 Samba AD 第一因素与属性读取，不表示 MFA、
嵌套组/主组等价性或经授权服务器的应用登录已完成。Spring Security 重构后的真实人类复验仍待反馈。
不在聊天、命令行或日志中传递人类密码。
新增 AD 路径尚未进行 Native 测试，不能复用旧 UI 原型的 Native 结论。
