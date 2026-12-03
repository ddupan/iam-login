# ADR 草案：会话 ID 与 OAuth2 令牌只存摘要

状态：提议（未实现）。仓库此前没有 ADR 目录或编号约定，本文暂放 `docs/`；采纳后若建立
`docs/adr/`，再迁入并编号。

## 背景

两类可直接充当凭据的值目前以明文落库：

- Spring Session JDBC 的 `SPRING_SESSION.SESSION_ID`（`db/migration/*/V3__sessions.sql`），即浏览器
  cookie 中的会话 ID。持有它等同于持有一个已完成登录的会话（SSO 有效期默认 12 小时）。
- 授权服务器 `oauth2_authorization` 表的 `authorization_code_value`、`access_token_value`、
  `oidc_id_token_value`、`refresh_token_value`、`user_code_value`、`device_code_value`
  （`V2__authorization_server.sql`）。其中 refresh token 寿命最长，访问令牌是自包含 JWT。

数据库只读权限、备份或快照外泄后，这些值可以直接使用。目标是“落库只存摘要，请求时对提交值求摘要再查找”，
与口令存储的思路相同；这些值本身是高熵随机串或签名 JWT，用不加盐的 SHA-256 即可（`user_code` 例外，见下）。

以下结论的来源标注：**[源码]** 指本仓库代码或依赖 jar 的字节码（Spring Session JDBC 4.1.1、
Spring Authorization Server 7.2.0）；**[文档]** 指官方参考文档；**[推断]** 为尚未用测试证实的判断。

## 一、会话 ID

### 框架行为

- `JdbcIndexedSessionRepository` 的每条 SQL 都可替换（`setCreateSessionQuery`、`setGetSessionQuery`、
  `setUpdateSessionQuery`、`setDeleteSessionQuery`、`setListSessionsByPrincipalNameQuery` 等），官方推荐用
  `SessionRepositoryCustomizer<JdbcIndexedSessionRepository>` bean 注入 **[文档]**。
- 会话 ID 由 `SessionIdGenerator` bean 生成，默认 `UuidSessionIdGenerator` **[文档]**。
- `findById` 读出的会话对象，其 ID 取自查询结果的 `SESSION_ID` 列，而不是调用方传入的值 **[源码]**。
  `SessionRepositoryFilter` 在会话 ID 与请求携带的 ID 不同时会重写 cookie **[推断，依据 Spring Session
  的 cookie 解析逻辑]**。因此若只把列改成摘要、查询原样返回该列，浏览器会被写入摘要值，下一次请求即失效。
- 会话属性表以 `PRIMARY_ID`（另一个随机 UUID）关联，不含会话 ID，无需改动 **[源码，V3 schema]**。
- 本仓库直接读写 `SESSION_ID` 的只有 `SecondFactors.endOtherSessions`（保留当前会话、结束其它会话）
  **[源码]**。

### 选项

**S1：替换 SQL，在数据库内求摘要（推荐）。** 写入、更新、删除时对绑定参数求摘要：PostgreSQL
`encode(sha256(convert_to(?, 'UTF8')), 'hex')`，MySQL `SHA2(?, 256)`，两者都输出小写十六进制。
读取查询用一个只含绑定参数的 CTE，把调用方传入的原值作为 `SESSION_ID` 列返回、用其摘要做匹配，
会话对象的 ID 因此仍是原值，cookie 不变。按 principal 列出会话的查询只能返回摘要（原值不可恢复），
删除查询需同时接受原值的摘要或摘要本身。`SecondFactors` 在 Java 中算同样的摘要后比较。

- 代价：每种数据库一套 SQL（随 Flyway 的 `{vendor}` 目录维护两份）；依赖框架内部结果集列名，
  升级 Spring Session 时必须靠真实存储的往返测试（`SessionRoundTrip` 一类）兜底；原值仍经由连接
  传到数据库，开启语句或参数日志的数据库会记下它。
- `SESSION_ID` 现为 `CHAR(36)`，十六进制摘要 64 字符，须加宽列。

**S2：自写 `SessionRepository`（jOOQ），在应用内求摘要。** 完全掌控，但要自己实现过期清理、
按 principal 索引、属性增量保存与会话固定防护所需的换 ID，等于维护一份 Spring Session JDBC。
不推荐。

**S3：维持明文，靠访问控制。** 限制数据库账号、加密备份、缩短 SSO 时长。成本最低，
不消除风险；无论是否实施 S1 都应保留。

`SessionIdGenerator` 本身解决不了问题：生成的值既是 cookie 也是主键，无法让两者不同。可以顺带
换成 256 位随机值，但不是必要条件。

### 迁移（S1）

1. 扩展：迁移脚本把 `SESSION_ID` 加宽到 64；新代码上线。
2. 迁移：同一脚本把现存行改写为摘要（PostgreSQL / MySQL 各用上面的函数），或直接清空会话表。
   单副本部署、Flyway 在启动时先于流量执行，因此可与新代码同一次发布完成。
3. 收缩：无旧格式读取路径需要移除。回滚到旧版本时旧代码读不到摘要行，全部用户需重新登录，
   不造成越权。

## 二、OAuth2 令牌

### 框架行为

- `JdbcOAuth2AuthorizationService.findByToken` 以令牌值精确匹配对应列；写入由可替换的
  `AuthorizationParametersMapper` 生成参数，读取由 `RowMapper` 重建 `OAuth2Authorization`，
  其中各令牌对象的值即列中所存 **[源码；本仓库已替换这两者以使用白名单 JSON]**。
- 框架查到授权后，主要使用令牌对象的签发、过期时间、元数据与声明，不再比对值 **[源码，字节码检查
  各 provider 对 `getTokenValue` 的调用]**。读出值并再次写回的场景有：
  - 作废（`OAuth2AuthenticationProviderUtils.invalidate`）按原值复制令牌后保存——写入时必须识别
    已是摘要的值，不能二次求摘要。
  - refresh token 复用（`reuseRefreshTokens=true`）把库中的 refresh token 原样返回给客户端——存摘要后
    会返回摘要。本仓库托管客户端与 CIMD 客户端已固定为 `false`（`RegisteredClients`、
    `ClientIdMetadataDocuments`）**[源码]**，实施时须对所有客户端强制并校验。
  - 内省结果令牌携带库中值，但响应体只含声明 **[推断，需测试确认]**。
- ID token 声明另存于元数据，userinfo 与 refresh 时重签 ID token 只用声明 **[源码，本仓库
  `userInfo` 与框架 refresh provider]**。
- 本仓库自己按令牌值查询的地方：`DeviceOpenIdScope`、`DeviceIdToken` 经 `findByToken`（无需改动）；
  待合并的 `SingleUseGrants`（PR #47）直接以 jOOQ 按值加锁——必须改用同一摘要函数。

### 选项

**T1：包装 `JdbcOAuth2AuthorizationService`，应用内求摘要（推荐）。** 参数映射器把六个令牌值写成
`sha256:<hex>`（已带前缀的原样写入，保证作废、再保存不二次求摘要）；`findByToken` 先对传入值求摘要
再委托。读出的授权里令牌值是摘要，按上面的分析不影响框架流程，前提是 refresh token 不复用。
同一摘要函数供 `SingleUseGrants` 等直接 SQL 使用。顺带收益：MySQL 上 JWT 列只能前缀索引，
定长摘要可完整索引。

- 代价：一个约百行的包装类与一组集成测试（授权码、refresh 轮换、设备码、内省、撤销、
  RP 发起的登出各走一遍）；升级 Spring Authorization Server 时需复查新出现的 `getTokenValue` 用法。
- `user_code` 熵低（8 个字母），不加盐摘要可被离线穷举；它几分钟即过期，可接受。若要更强，
  对所有值改用带服务端密钥的 HMAC，代价是多一份需轮换的密钥，且轮换会使现存令牌失效。

**T2：自写 `OAuth2AuthorizationService`（jOOQ）。** 可同时解决 PR #47 的并发问题，但要重写框架
已有的序列化与查询，不推荐。

**T3：缩短寿命，不改存储。** 降低 refresh token 有效期、加密备份。与 S3 一样应作为基线保留。

`state` 列同样用于查找（同意页），值短期有效、不足以单独换取令牌，可留到第二步按同一方式处理。

### 迁移（T1）

1. 扩展：新代码写摘要；`findByToken` 先查摘要，查不到再查原值（兼容存量行）。
2. 迁移：厂商 SQL 回填：PostgreSQL `'sha256:' || encode(sha256(convert_to(col, 'UTF8')), 'hex')`，
   MySQL `CONCAT('sha256:', SHA2(col, 256))`（MySQL 列为 blob，先按 UTF-8 转换），仅改写尚无前缀的行。
3. 收缩：确认无原值行后，下一版本删除原值回退查询。

单副本且迁移先于流量时，可把 1、2 合并为一次发布、省去回退查询；代价是回滚到旧版本时所有令牌失效，
客户端需重新授权。

## 建议

先做 T1（refresh token 寿命最长，收益最大，且完全在应用内、不依赖数据库方言），再做 S1。
两者都以真实数据库（PostgreSQL 与 MySQL）的集成测试验证完整流程，再按上述步骤迁移；
S3/T3 的访问控制与备份加密同时保留。实施前需维护者确认：是否接受回滚即失效的合并发布，
以及 `user_code` 是否需要 HMAC。
