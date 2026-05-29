package config

import (
	"errors"
	"fmt"
	"os"
	"strings"

	toml "github.com/pelletier/go-toml/v2"
)

type Config struct {
	Server       ServerConfig       `toml:"server"`
	Database     DatabaseConfig     `toml:"database"`
	Security     SecurityConfig     `toml:"security"`
	Email        EmailConfig        `toml:"email"`
	Captcha      CaptchaConfig      `toml:"captcha"`
	RateLimit    RateLimitConfig    `toml:"rate_limit"`
	DirectAccess DirectAccessConfig `toml:"direct_access"`
	Admin        AdminConfig        `toml:"admin"`
	Log          LogConfig          `toml:"log"`
	Storage      StorageConfig      `toml:"storage"`
	Site         SiteConfig         `toml:"site"`
}

type SiteConfig struct {
	SiteName    string `toml:"site_name"`
	Description string `toml:"description"`
	Keywords    string `toml:"keywords"`
	Footer      string `toml:"footer"`
}

type DirectAccessConfig struct {
	Allow   bool   `toml:"allow"`
	KeyName string `toml:"key_name"`
	Key     string `toml:"key"`
}

type EmailConfig struct {
	Host     string `toml:"host"`
	Port     int    `toml:"port"`
	Username string `toml:"username"`
	Password string `toml:"password"`
	From     string `toml:"from"`
	TLS      bool   `toml:"tls"`
}

type CaptchaConfig struct {
	Enabled    bool   `toml:"enabled"`
	Mode       string `toml:"mode"`
	TTLSeconds int    `toml:"ttl_seconds"`
}

type RateLimitConfig struct {
	Enabled         bool `toml:"enabled"`           // 是否启用登录限速
	MaxAttempts     int  `toml:"max_attempts"`       // 窗口内最大失败次数
	WindowMinutes   int  `toml:"window_minutes"`     // 统计窗口（分钟）
	LockoutMinutes  int  `toml:"lockout_minutes"`    // 封锁时长（分钟）
	IPMaxAttempts   int  `toml:"ip_max_attempts"`    // 同 IP 最大失败次数
}

type ServerConfig struct {
	Address     string `toml:"address"`
	AutoTLS     bool   `toml:"auto_tls"`
	ACMEmail    string `toml:"acme_email"`
	CertDataDir string `toml:"cert_data_dir"`
	HTTPSPort   string `toml:"https_port"`
	HTTPPort    string `toml:"http_port"`
}

type DatabaseConfig struct {
	Path string `toml:"path"`
}

type SecurityConfig struct {
	PrivateKeyPath string   `toml:"private_key_path"`
	PublicKeyPath  string   `toml:"public_key_path"`
	CookieName     string   `toml:"cookie_name"`
	CookieDomain   string   `toml:"cookie_domain"`
	CookieSecure   bool     `toml:"cookie_secure"`
	TokenExpiry    string   `toml:"token_expiry"`
	AllowRegister  bool     `toml:"allow_register"`
	AllowedOrigins []string `toml:"allowed_origins"` // CORS 白名单，空表示全放通（仅开发时使用）
	Issuer         string   `toml:"issuer"`          // JWT iss 字段，建议填服务公开 URL
}

type AdminConfig struct {
	DefaultUsername string `toml:"default_username"`
	DefaultPassword string `toml:"default_password"`
}

type LogConfig struct {
	Dir   string `toml:"dir"`
	Level string `toml:"level"`
}

type StorageConfig struct {
	Enabled      bool   `toml:"enabled"`
	Endpoint     string `toml:"endpoint"`      // S3-compatible endpoint URL
	AccessKey    string `toml:"access_key"`
	SecretKey    string `toml:"secret_key"`
	Bucket       string `toml:"bucket"`
	Region       string `toml:"region"`        // 默认 "auto"（Cloudflare R2）
	CustomDomain string `toml:"custom_domain"` // CDN 域名，用于返回头像 URL
}

func originsToTOML(origins []string) string {
	if len(origins) == 0 {
		return ""
	}
	quoted := make([]string, len(origins))
	for i, o := range origins {
		quoted[i] = `"` + strings.ReplaceAll(o, `"`, `\"`) + `"`
	}
	return strings.Join(quoted, ",")
}

func Default() Config {
	return Config{
		Server: ServerConfig{
			Address:     ":8090",
			AutoTLS:     false,
			ACMEmail:    "",
			CertDataDir: "./certmagic_data",
			HTTPSPort:   "443",
			HTTPPort:    "80",
		},
		Database: DatabaseConfig{Path: "./goauth.db"},
		Security: SecurityConfig{
			PrivateKeyPath: "./keys/private.pem",
			PublicKeyPath:  "./keys/public.pem",
			CookieName:     "_goauth_token",
			CookieDomain:   "",
			CookieSecure:   false,
			TokenExpiry:    "720h",
			AllowRegister:  true,
			Issuer:         "goauth",
		},
		Email: EmailConfig{
			Host: "",
			Port: 465,
			TLS:  true,
		},
		Captcha: CaptchaConfig{
			Enabled:    true,
			Mode:       "click_text",
			TTLSeconds: 180,
		},
		RateLimit: RateLimitConfig{
			Enabled:        true,
			MaxAttempts:    5,
			WindowMinutes:  10,
			LockoutMinutes: 15,
			IPMaxAttempts:  20,
		},
		DirectAccess: DirectAccessConfig{
			Allow:   true,
			KeyName: "x-access-key",
			Key:     "change_me",
		},
		Admin: AdminConfig{
			DefaultUsername: "admin",
			DefaultPassword: "52op",
		},
		Log: LogConfig{Dir: "./logs", Level: "info"},
		Storage: StorageConfig{
			Enabled: false,
			Region:  "auto",
		},
		Site: SiteConfig{
			SiteName: "GoAuth",
		},
	}
}

func Load(path string) (Config, error) {
	if path == "" {
		path = "config.toml"
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		cfg := Default()
		if err := Save(path, cfg); err != nil {
			return Config{}, err
		}
		return cfg, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	var cfg Config
	if err := toml.Unmarshal(b, &cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func Save(path string, cfg Config) error {
	content := fmt.Sprintf(`# GoAuth 配置文件

[server]
address = "%s"
auto_tls = %t
acme_email = "%s"
cert_data_dir = "%s"
https_port = "%s"
http_port = "%s"

[database]
path = "%s"

[security]
private_key_path = "%s"   # RSA 私钥路径，首次启动自动生成
public_key_path = "%s"    # RSA 公钥路径，供其他服务验证 JWT
cookie_name = "%s"         # SSO Cookie 名称
cookie_domain = "%s"       # Cookie 作用域，多子域共享登录填 ".yourdomain.com"
cookie_secure = %t         # 生产环境设为 true（HTTPS）
token_expiry = "%s"        # JWT 有效期
allow_register = %t        # 是否开放自助注册
issuer = "%s"              # JWT iss 字段，建议填服务公开 URL，如 https://auth.example.com
# CORS 白名单，留空表示全放通（仅开发环境使用）
# 生产环境示例：allowed_origins = ["https://app.example.com","https://*.example.com"]
allowed_origins = [%s]

# 邮件配置
[email]
host = "%s"               # SMTP 服务器，如 smtp.qq.com / smtp.163.com
port = %d                  # 端口：TLS=465，STARTTLS=587
username = "%s"           # 发件邮箱账号
password = "%s"           # SMTP 密码或授权码
from = "%s"               # 发件人显示地址（可与 username 相同）
tls = %t                   # true=SSL/TLS（465），false=STARTTLS（587）

# 图形验证码配置
[captcha]
enabled = %t               # 是否在发送验证码前要求完成图形验证码
mode = "%s"                # click_text / click_shape / slide / drag / rotate / random
ttl_seconds = %d           # 验证码图片有效期（秒）

# 登录失败限速
[rate_limit]
enabled = %t               # 是否启用密码登录失败限速
max_attempts = %d          # 窗口内同账号最大失败次数
window_minutes = %d        # 统计窗口（分钟）
lockout_minutes = %d       # 超限后封锁时长（分钟）
ip_max_attempts = %d       # 同 IP 在窗口内最大失败次数

# 直接访问控制（关闭后只允许携带正确请求头的反向代理访问）
[direct_access]
allow = %t                 # true=允许直接访问，false=必须通过反向代理
key_name = "%s"            # 反向代理需携带的请求头名称
key = "%s"                 # 请求头值，Nginx: proxy_set_header <key_name> <key>

[admin]
default_username = "%s"
default_password = "%s"

[log]
dir = "%s"                 # 日志目录，按天生成文件（如 logs/2006-01-02.log）
level = "%s"               # 日志等级：debug / info（含访问日志）/ warn / error（不含访问日志）

# 对象存储（头像文件上传，兼容 S3 协议，如 Cloudflare R2）
[storage]
enabled = %t               # true=启用文件上传，false=仅支持 URL 方式设置头像
endpoint = "%s"            # S3-compatible endpoint，如 https://xxx.r2.cloudflarestorage.com
access_key = "%s"
secret_key = "%s"
bucket = "%s"
region = "%s"              # Cloudflare R2 填 "auto"
custom_domain = "%s"       # CDN 域名（留空则拼接 endpoint+bucket），如 https://cdn.example.com

# 站点信息
[site]
site_name = "%s"           # 站点名称，用于邮件标题和内容（替代硬编码的 "GoAuth"）
description = "%s"         # 站点描述
keywords = "%s"            # SEO 关键词
footer = "%s"              # 页脚内容（支持 HTML）
`,
		cfg.Server.Address, cfg.Server.AutoTLS, cfg.Server.ACMEmail,
		cfg.Server.CertDataDir, cfg.Server.HTTPSPort, cfg.Server.HTTPPort,
		cfg.Database.Path,
		cfg.Security.PrivateKeyPath, cfg.Security.PublicKeyPath,
		cfg.Security.CookieName, cfg.Security.CookieDomain,
		cfg.Security.CookieSecure, cfg.Security.TokenExpiry, cfg.Security.AllowRegister,
		cfg.Security.Issuer,
		originsToTOML(cfg.Security.AllowedOrigins),
		cfg.Email.Host, cfg.Email.Port, cfg.Email.Username, cfg.Email.Password, cfg.Email.From, cfg.Email.TLS,
		cfg.Captcha.Enabled, cfg.Captcha.Mode, cfg.Captcha.TTLSeconds,
		cfg.RateLimit.Enabled, cfg.RateLimit.MaxAttempts, cfg.RateLimit.WindowMinutes,
		cfg.RateLimit.LockoutMinutes, cfg.RateLimit.IPMaxAttempts,
		cfg.DirectAccess.Allow, cfg.DirectAccess.KeyName, cfg.DirectAccess.Key,
		cfg.Admin.DefaultUsername, cfg.Admin.DefaultPassword,
		cfg.Log.Dir, cfg.Log.Level,
		cfg.Storage.Enabled, cfg.Storage.Endpoint, cfg.Storage.AccessKey, cfg.Storage.SecretKey,
		cfg.Storage.Bucket, cfg.Storage.Region, cfg.Storage.CustomDomain,
		cfg.Site.SiteName, cfg.Site.Description, cfg.Site.Keywords, cfg.Site.Footer,
	)
	return os.WriteFile(path, []byte(content), 0644)
}
