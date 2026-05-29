package handlers

import (
	"database/sql"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"goauth/internal/utils"

	"github.com/gin-gonic/gin"
)

var usernameRe = regexp.MustCompile(`^[a-zA-Z0-9_\-]{3,32}$`)

type loginReq struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Remember bool   `json:"remember"`
}

type registerReq struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

func (h *Handler) Login(c *gin.Context) {
	var req loginReq
	if err := c.ShouldBindJSON(&req); err != nil {
		utils.Fail(c, 400, "请求格式无效")
		return
	}
	username := strings.TrimSpace(req.Username)
	if username == "" || req.Password == "" {
		utils.Fail(c, 400, "用户名和密码不能为空")
		return
	}

	ip := c.ClientIP()
	rl := h.Cfg.RateLimit

	// 限速检查
	if rl.Enabled && rl.MaxAttempts > 0 {
		window := fmt.Sprintf("-%d minutes", rl.WindowMinutes)
		lockout := fmt.Sprintf("-%d minutes", rl.LockoutMinutes)

		// 同账号+同IP 在封锁期内失败次数（防爆破，不影响其他 IP 的真实用户）
		var accFails int
		h.DB.QueryRow(
			`SELECT COUNT(*) FROM login_attempts WHERE identifier=? AND ip=? AND success=0 AND created_at >= datetime('now',?)`,
			strings.ToLower(username), ip, lockout,
		).Scan(&accFails)
		if accFails >= rl.MaxAttempts {
			utils.Fail(c, 429, fmt.Sprintf("该账号登录失败次数过多，请 %d 分钟后再试", rl.LockoutMinutes))
			return
		}

		// 同 IP 在窗口内对所有账号的失败总数（防分布式爆破）
		if rl.IPMaxAttempts > 0 {
			var ipFails int
			h.DB.QueryRow(
				`SELECT COUNT(*) FROM login_attempts WHERE ip=? AND success=0 AND created_at >= datetime('now',?)`,
				ip, window,
			).Scan(&ipFails)
			if ipFails >= rl.IPMaxAttempts {
				utils.Fail(c, 429, fmt.Sprintf("来自该 IP 的登录失败次数过多，请 %d 分钟后再试", rl.WindowMinutes))
				return
			}
		}
	}

	var id int64
	var dbUsername, email, hash, role string
	var status int
	err := h.DB.QueryRow(
		`SELECT id,username,email,password_hash,role,status FROM users WHERE username=? OR email=?`,
		username, strings.ToLower(username),
	).Scan(&id, &dbUsername, &email, &hash, &role, &status)
	if err == sql.ErrNoRows {
		h.recordLoginAttempt(username, ip, false)
		utils.Fail(c, 401, "用户名或密码错误")
		return
	}
	if err != nil {
		utils.Fail(c, 500, "服务器错误")
		return
	}
	if !utils.VerifyPassword(hash, req.Password) {
		h.recordLoginAttempt(strings.ToLower(dbUsername), ip, false)
		utils.Fail(c, 401, "用户名或密码错误")
		return
	}
	if status != 1 {
		utils.Fail(c, 403, "账号已禁用")
		return
	}

	// 登录成功：记录成功并清理旧失败记录
	h.recordLoginAttempt(strings.ToLower(dbUsername), ip, true)

	exp := h.TokenExp
	if req.Remember {
		exp = 30 * 24 * time.Hour
	}

	token, err := utils.GenerateToken(h.PrivateKey, id, dbUsername, email, role, h.Cfg.Security.Issuer, exp)
	if err != nil {
		utils.Fail(c, 500, "生成 token 失败")
		return
	}

	h.setAuthCookie(c, token, exp)
	utils.OK(c, gin.H{"token": token, "username": dbUsername, "email": email, "role": role})
}

func (h *Handler) recordLoginAttempt(identifier, ip string, success bool) {
	s := 0
	if success {
		s = 1
	}
	h.DB.Exec(
		`INSERT INTO login_attempts(identifier, ip, success) VALUES(?,?,?)`,
		identifier, ip, s,
	)
	// 清理 7 天前的旧记录，防止表膨胀
	h.DB.Exec(`DELETE FROM login_attempts WHERE created_at < datetime('now','-7 days')`)
}

func (h *Handler) Register(c *gin.Context) {
	if !h.Cfg.Security.AllowRegister {
		utils.Fail(c, 403, "注册已关闭")
		return
	}
	var req registerReq
	if err := c.ShouldBindJSON(&req); err != nil {
		utils.Fail(c, 400, "请求格式无效")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	if !usernameRe.MatchString(req.Username) {
		utils.Fail(c, 400, "用户名只能包含字母、数字、下划线或连字符，长度 3-32")
		return
	}
	if req.Email == "" || len(req.Password) < 6 {
		utils.Fail(c, 400, "邮箱不能为空，密码至少6位")
		return
	}

	// 检查唯一性
	var count int
	h.DB.QueryRow(`SELECT COUNT(*) FROM users WHERE username=? OR email=?`, req.Username, req.Email).Scan(&count)
	if count > 0 {
		utils.Fail(c, 409, "用户名或邮箱已被注册")
		return
	}

	hash, err := utils.HashPassword(req.Password)
	if err != nil {
		utils.Fail(c, 500, "服务器错误")
		return
	}
	res, err := h.DB.Exec(
		`INSERT INTO users(username,email,password_hash,role,status) VALUES(?,?,?,'user',1)`,
		req.Username, req.Email, hash,
	)
	if err != nil {
		utils.Fail(c, 500, "注册失败")
		return
	}
	id, _ := res.LastInsertId()
	utils.OK(c, gin.H{"id": id, "username": req.Username})
}

func (h *Handler) Logout(c *gin.Context) {
	h.clearAuthCookie(c)
	utils.OK(c, nil)
}

// LogoutAndRedirect 用于 SSO 单点退出：清除 cookie 后跳回来源站
func (h *Handler) LogoutAndRedirect(c *gin.Context) {
	h.clearAuthCookie(c)
	redirect := c.Query("redirect")
	if redirect == "" || (!strings.HasPrefix(redirect, "http://") && !strings.HasPrefix(redirect, "https://")) {
		c.Redirect(302, "/login")
		return
	}
	c.Redirect(302, redirect)
}

func (h *Handler) Me(c *gin.Context) {
	uid := c.GetInt64("user_id")
	var avatarURL string
	h.DB.QueryRow(`SELECT COALESCE(avatar_url,'') FROM users WHERE id=?`, uid).Scan(&avatarURL)
	utils.OK(c, gin.H{
		"user_id":    uid,
		"username":   c.GetString("username"),
		"email":      c.GetString("email"),
		"role":       c.GetString("role"),
		"avatar_url": avatarURL,
		"token":      c.GetString("raw_token"),
	})
}

// Verify 供其他服务调用，验证 token 并返回用户信息
func (h *Handler) Verify(c *gin.Context) {
	var body struct {
		Token string `json:"token"`
	}
	// 支持 JSON body 或 query param
	token := c.Query("token")
	if token == "" {
		_ = c.ShouldBindJSON(&body)
		token = body.Token
	}
	// 也允许从 Authorization 头读取
	if token == "" {
		auth := c.GetHeader("Authorization")
		if strings.HasPrefix(auth, "Bearer ") {
			token = strings.TrimPrefix(auth, "Bearer ")
		}
	}
	if token == "" {
		utils.Fail(c, 400, "缺少 token")
		return
	}

	claims, err := utils.ParseToken(h.PublicKey, strings.TrimSpace(token))
	if err != nil {
		utils.Fail(c, 401, "token 无效或已过期")
		return
	}
	utils.OK(c, gin.H{
		"user_id":  claims.UserID,
		"username": claims.Username,
		"email":    claims.Email,
		"role":     claims.Role,
	})
}

func (h *Handler) setAuthCookie(c *gin.Context, token string, exp time.Duration) {
	c.SetSameSite(http.SameSiteNoneMode)
	c.SetCookie(
		h.Cfg.Security.CookieName,
		token,
		int(exp.Seconds()),
		"/",
		h.Cfg.Security.CookieDomain,
		h.Cfg.Security.CookieSecure,
		true, // HttpOnly
	)
}

func (h *Handler) clearAuthCookie(c *gin.Context) {
	c.SetSameSite(http.SameSiteNoneMode)
	c.SetCookie(
		h.Cfg.Security.CookieName,
		"",
		-1,
		"/",
		h.Cfg.Security.CookieDomain,
		h.Cfg.Security.CookieSecure,
		true,
	)
}
