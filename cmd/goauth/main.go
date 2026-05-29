package main

import (
	"embed"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"time"

	"goauth/internal/config"
	"goauth/internal/db"
	"goauth/internal/handlers"
	"goauth/internal/middleware"
	"goauth/internal/utils"

	"github.com/gin-gonic/gin"
)

//go:embed web
var webFS embed.FS

func main() {
	adminFlag    := flag.String("admin",    "", "修改管理员账号名")
	adminPwdFlag := flag.String("adminpwd", "", "修改管理员密码")
	unlockFlag   := flag.String("unlock",   "", "解锁指定账号的登录限速记录")
	flag.Parse()

	cfg, err := config.Load("config.toml")
	if err != nil {
		log.Fatalf("加载配置失败: %v", err)
	}

	database, err := db.Open(cfg.Database.Path)
	if err != nil {
		log.Fatalf("打开数据库失败: %v", err)
	}
	defer database.Close()

	// ── CLI 模式：执行完立即退出，不启动服务 ──────────────────
	if *adminFlag != "" || *adminPwdFlag != "" {
		if err := cliUpdateAdmin(database, *adminFlag, *adminPwdFlag); err != nil {
			fmt.Fprintln(os.Stderr, "错误:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	if *unlockFlag != "" {
		if err := cliUnlock(database, *unlockFlag); err != nil {
			fmt.Fprintln(os.Stderr, "错误:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	// ── 正常启动服务 ───────────────────────────────────────────
	priv, pub, err := utils.LoadOrGenRSAKeys(cfg.Security.PrivateKeyPath, cfg.Security.PublicKeyPath)
	if err != nil {
		log.Fatalf("初始化密钥失败: %v", err)
	}
	fmt.Println("✅ RSA 密钥已就绪")

	tokenExp, err := time.ParseDuration(cfg.Security.TokenExpiry)
	if err != nil {
		tokenExp = 720 * time.Hour
	}

	adminHash, err := utils.HashPassword(cfg.Admin.DefaultPassword)
	if err != nil {
		log.Fatalf("密码哈希失败: %v", err)
	}
	if err := db.EnsureDefaultAdmin(database, cfg.Admin.DefaultUsername, adminHash); err != nil {
		log.Fatalf("初始化管理员失败: %v", err)
	}

	if cfg.Log.Dir != "" {
		w, ginAccess, err := utils.InitLogger(cfg.Log.Dir, cfg.Log.Level)
		if err != nil {
			log.Printf("日志初始化失败，将输出到 stderr: %v", err)
		} else {
			gin.DefaultWriter = w
			gin.DefaultErrorWriter = w
			if !ginAccess {
				gin.SetMode(gin.ReleaseMode)
			}
		}
	}

	h := handlers.New(database, &cfg, "config.toml", priv, pub, tokenExp)

	// 每小时清理过期验证码、验证码挑战、登录失败记录
	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for range ticker.C {
			h.CleanExpiredData()
		}
	}()

	r := gin.New()
	level := cfg.Log.Level
	if level == "" || level == "debug" || level == "info" {
		r.Use(middleware.DirectAccess(&cfg), gin.Logger(), gin.Recovery(), middleware.CORS(cfg.Security.AllowedOrigins))
	} else {
		r.Use(middleware.DirectAccess(&cfg), gin.Recovery(), middleware.CORS(cfg.Security.AllowedOrigins))
	}

	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		log.Fatalf("嵌入 web 目录失败: %v", err)
	}
	r.StaticFS("/static", http.FS(sub))

	r.GET("/", func(c *gin.Context) { c.Redirect(302, "/login") })
	r.GET("/login", servePage(sub, "login.html"))
	r.GET("/register", servePage(sub, "register.html"))
	r.GET("/dashboard", servePage(sub, "dashboard.html"))
	r.GET("/profile", servePage(sub, "profile.html"))

	r.POST("/api/auth/login", h.Login)
	r.POST("/api/auth/register", h.Register)
	r.POST("/api/auth/register-code", h.RegisterWithCode)
	r.POST("/api/auth/logout", h.Logout)
	r.GET("/logout", h.LogoutAndRedirect)
	r.POST("/api/auth/verify", h.Verify)
	r.GET("/api/auth/verify", h.Verify)
	r.GET("/api/captcha", h.GetCaptcha)
	r.POST("/api/captcha/verify", h.VerifyCaptcha)
	r.POST("/api/auth/send-code", h.SendEmailCode)
	r.POST("/api/auth/login-code", h.LoginByEmailCode)
	r.GET("/.well-known/jwks.json", h.JWKS)
	r.GET("/api/jwks", h.JWKS)
	r.GET("/api/public-key", h.PublicKeyPEM)

	r.GET("/api/site-info", func(c *gin.Context) {
		sn := cfg.Site.SiteName
		if sn == "" {
			sn = "GoAuth"
		}
		utils.OK(c, gin.H{
			"site_name":   sn,
			"description": cfg.Site.Description,
			"keywords":    cfg.Site.Keywords,
			"footer":      cfg.Site.Footer,
		})
	})

	authed := r.Group("/api")
	authed.Use(middleware.RequireAuth(pub, cfg.Security.CookieName))
	{
		authed.GET("/auth/me", h.Me)
		authed.POST("/user/change-password", h.ChangePassword)
		authed.PUT("/user/avatar", h.UpdateAvatar)
		authed.POST("/user/change-email/send-code", h.SendChangeEmailCode)
		authed.POST("/user/change-email/confirm", h.ConfirmChangeEmail)
	}

	admin := authed.Group("/admin")
	admin.Use(middleware.RequireAdmin())
	{
		admin.GET("/users", h.ListUsers)
		admin.GET("/users/:id", h.GetUser)
		admin.POST("/users", h.CreateUser)
		admin.PUT("/users/:id", h.UpdateUser)
		admin.DELETE("/users/:id", h.DeleteUser)
		admin.POST("/users/:id/reset-password", h.ResetPassword)
		admin.POST("/users/:id/unlock", h.UnlockUser)
		admin.GET("/settings", h.GetSettings)
		admin.PUT("/settings", h.UpdateSettings)
		admin.POST("/settings/test-email", h.TestEmail)
		admin.POST("/settings/test-s3", h.TestS3)
	}

	fmt.Printf("GoAuth 运行在 %s\n", cfg.Server.Address)
	if err := r.Run(cfg.Server.Address); err != nil {
		log.Fatalf("服务启动失败: %v", err)
	}
}

func servePage(sub fs.FS, name string) gin.HandlerFunc {
	return func(c *gin.Context) {
		data, err := fs.ReadFile(sub, name)
		if err != nil {
			c.String(404, "Not Found")
			return
		}
		c.Data(200, "text/html; charset=utf-8", data)
	}
}
