# GoAuth

轻量级统一认证中心（SSO），基于 Go + Gin + SQLite，签发 RS256 JWT 供多服务共享登录态。

## 特性

- **SSO 单点登录** — 一处登录，多服务（SimpliSave、planB、Formail 等）共享
- **RS256 JWT** — RSA 密钥对自动生成，支持 JWKS 标准接口分发公钥
- **跨子域 Cookie** — `cookie_domain` 设为父域名即可全子域无感登录
- **图形验证码** — 内置 6 种验证模式（点选文字/形状、滑块、拖动、旋转、随机）
- **邮箱验证** — SMTP 发信，支持验证码登录、改密、改邮箱
- **登录限速** — 账号级 + IP 级双维度防暴力破解
- **管理后台** — Web 界面管理用户、系统设置、测试邮件/S3
- **头像管理** — 支持 S3 兼容对象存储上传或 URL 直链
- **CLI 工具** — 命令行改管理员账号密码、解锁被限速用户
- **嵌入式前端** — HTML 页面通过 `embed.FS` 编译进二进制，单文件部署

## 快速开始

```bash
# 克隆并启动（首次运行自动生成 config.toml 和 RSA 密钥对）
go build -o goauth ./cmd/goauth
./goauth
```

编辑 `config.toml`，至少配置以下项：

```toml
[security]
cookie_domain = ".yourdomain.com"   # 跨子域共享登录
cookie_secure = true                 # 生产 HTTPS 环境
issuer = "https://auth.yourdomain.com"
allow_register = false               # 关闭公开注册

[admin]
default_username = "admin"
default_password = "请立即修改"
```

## 配置说明

| 配置节 | 说明 |
|--------|------|
| `[server]` | 监听地址、AutoTLS（HTTPS 自动证书） |
| `[database]` | SQLite 数据库路径 |
| `[security]` | RSA 密钥路径、JWT 有效期、CORS、Cookie 配置 |
| `[email]` | SMTP 发信配置 |
| `[captcha]` | 图形验证码模式与有效期 |
| `[rate_limit]` | 登录失败限速策略 |
| `[direct_access]` | 直接访问控制（需反向代理时关闭） |
| `[admin]` | 默认管理员账号密码（首次启动后修改） |
| `[log]` | 日志目录与级别 |
| `[storage]` | S3 对象存储（头像上传，适配 Cloudflare R2） |
| `[site]` | 站点名称、描述、页脚 |

## API 端点

| 端点 | 说明 | 认证 |
|------|------|------|
| `GET /login` | 登录页（支持 `?redirect=`） | - |
| `GET /register` | 注册页 | - |
| `GET /dashboard` | 管理后台 | admin |
| `GET /profile` | 个人中心 | 登录 |
| `POST /api/auth/login` | 登录 | - |
| `POST /api/auth/login-code` | 验证码登录 | - |
| `POST /api/auth/logout` | 登出 | - |
| `GET /logout` | 登出并跳转 | - |
| `POST /api/auth/verify` | 验证 token | - |
| `GET /api/auth/me` | 当前用户信息 | 登录 |
| `POST /api/auth/send-code` | 发送邮箱验证码 | - |
| `PUT /api/user/avatar` | 更新头像 | 登录 |
| `POST /api/user/change-password` | 修改密码 | 登录 |
| `POST /api/user/change-email/send-code` | 换绑邮箱发验证码 | 登录 |
| `POST /api/user/change-email/confirm` | 确认换绑邮箱 | 登录 |
| `GET /api/captcha` | 获取图形验证码 | - |
| `POST /api/captcha/verify` | 验证图形验证码 | - |
| `GET /api/public-key` | RSA 公钥 PEM | - |
| `GET /.well-known/jwks.json` | JWKS 格式公钥 | - |
| `GET /api/site-info` | 站点信息 | - |
| `GET/POST /api/admin/users` | 用户列表/创建 | admin |
| `PUT/DELETE /api/admin/users/:id` | 修改/删除用户 | admin |
| `POST /api/admin/users/:id/reset-password` | 重置密码 | admin |
| `POST /api/admin/users/:id/unlock` | 解锁用户 | admin |
| `GET/PUT /api/admin/settings` | 系统设置 | admin |
| `POST /api/admin/settings/test-email` | 测试邮件 | admin |
| `POST /api/admin/settings/test-s3` | 测试 S3 | admin |

## SSO 集成

详见 [SSO.MD](./SSO.MD)。

### 接入流程

1. 获取 GoAuth 公钥（`GET /api/public-key` 或读取 `keys/public.pem`）
2. 将用户重定向至 `https://auth.example.com/login?redirect=https://app.example.com/sso/callback`
3. 回调路由接收 `?token=<JWT>`，用公钥验证签名
4. 从 JWT payload 获取 `email`、`role`、`name` 等字段建立本地会话

### SSO 中间件

接入服务应注册 before-request 中间件，自动检测 GoAuth Cookie：

- 未登录 + Cookie 有效 → 静默自动登录
- 已登录 + Cookie 失效 → 强制退出
- 已登录 + Cookie 用户切换 → 切换本地会话

## CLI 命令

```bash
# 修改管理员用户名
./goauth --admin newadmin

# 修改管理员密码
./goauth --adminpwd newpassword

# 解锁指定用户的登录限速
./goauth --unlock user@example.com
```

## 技术栈

- **语言**: Go 1.25
- **框架**: Gin
- **数据库**: SQLite (via modernc.org/sqlite，纯 Go 无 CGO)
- **JWT**: golang-jwt/jwt/v5 (RS256)
- **前端**: 原生 HTML 内联样式，通过 `embed.FS` 编译进二进制
- **验证码**: go-captcha/v2
- **对象存储**: AWS SDK Go v2 (S3 兼容)
- **日志**: 滚动文件日志，按天切割

## License

MIT
