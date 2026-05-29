# GoAuth SSO 配置指南

GoAuth 是本套系统的统一认证中心，负责颁发 RS256 JWT，供 SimpliSave、Formail、planB 等服务验证身份。

---

## 快速启动

### 1. 初始化配置

首次运行时，GoAuth 会在当前目录自动生成 `config.toml`：

```bash
./goauth
```

生成后编辑 `config.toml`，至少修改以下内容：

```toml
[server]
address = ":8090"
auto_tls = false          # 生产环境建议启用

[security]
cookie_name = "_goauth_token"
cookie_domain = ".it0731.cn"   # 关键：填父域名，所有子域名共享登录态
cookie_secure = true           # 生产 HTTPS 环境设为 true
token_expiry = "720h"          # JWT 有效期（默认 30 天）
allow_register = false         # 建议关闭公开注册，由管理员手动创建账号
issuer = "https://auth.it0731.cn"   # iss校验 token payload设置 iss值，一般填写auth服务器的域名就好，主要是要与客户端的SSO_ISSUER值匹配

[admin]
default_username = "admin"
default_password = "52op"   # 首次启动后立即在后台修改
```

### 2. RSA 密钥对

GoAuth 启动时若 `keys/private.pem` 不存在，会自动生成 RSA 2048 密钥对：

- `keys/private.pem` — 私钥（**仅 GoAuth 保管，勿外泄**）
- `keys/public.pem` — 公钥（供各服务验证 JWT）

### 3. 获取公钥

其他服务配置 SSO 时需要填入 GoAuth 的 RSA 公钥，有两种获取方式：

**方式一：HTTP 接口**
```bash
curl https://auth.it0731.cn/api/public-key
```

**方式二：直接读取文件**
```bash
cat keys/public.pem
```

输出示例：
```
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA...（省略）
-----END PUBLIC KEY-----
```

还可通过标准 JWKS 接口获取：
```bash
curl https://auth.it0731.cn/.well-known/jwks.json
```

---

## 跨子域 SSO（单点登录）

将 `cookie_domain` 设为 `.it0731.cn`（注意前面有点），可实现：

- 用户在 `auth.it0731.cn` 登录一次
- 访问 `save.it0731.cn`、`form.it0731.cn`、`note.it0731.cn` 均自动携带 Cookie
- **Formail** 等直接读 Cookie 的服务无需再次登录
- **planB / SimpliSave** 重定向到 GoAuth 时因已有 Cookie 会无感回调

> 如果各服务部署在不同顶级域名下，Cookie 无法共享，每次跳转 GoAuth 仍需登录，但登录态在 GoAuth 侧有效期内只需登录一次。

---

## SSO 登录重定向流程

其他服务将用户重定向至 GoAuth 时，使用如下格式：

```
https://auth.it0731.cn/login?redirect=https://save.it0731.cn/sso/callback
```

GoAuth 登录成功后，会将 JWT 追加到 redirect URL：

```
https://save.it0731.cn/sso/callback?token=<JWT>
```

各服务在回调路由中验证 token，建立本地会话。

---

## 角色说明

GoAuth 支持两种角色：

| 角色 | 说明 |
|------|------|
| `admin` | 管理员，在各接入服务中映射为 admin 权限 |
| `user` | 普通用户 |

各服务接收到 JWT 后，会读取 `role` 字段并在本地同步。

---

## 开放注册控制

```toml
[security]
allow_register = false   # 关闭后，/register 页面仍可访问但提交会被拒绝
```

建议生产环境关闭，通过管理后台 `https://auth.it0731.cn/dashboard` 手动创建账号。

---

## API 端点一览

| 端点 | 说明 |
|------|------|
| `GET /` | 跳转登录页 |
| `GET /login` | 登录页（支持 `?redirect=` 参数） |
| `GET /register` | 注册页 |
| `GET /dashboard` | 管理后台（需 admin） |
| `POST /api/auth/login` | 登录 API |
| `POST /api/auth/logout` | 登出 |
| `GET /api/auth/me` | 获取当前用户信息 |
| `GET /api/auth/verify` | 验证 token 有效性（供其他服务调用） |
| `GET /api/public-key` | 获取 RSA 公钥 PEM |
| `GET /.well-known/jwks.json` | JWKS 格式公钥 |
| `GET /api/admin/users` | 用户列表（需 admin） |
| `POST /api/admin/users` | 创建用户（需 admin） |
| `PUT /api/admin/users/:id` | 修改用户（需 admin） |
| `DELETE /api/admin/users/:id` | 删除用户（需 admin） |
