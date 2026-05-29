package handlers

import (
	"database/sql"
	"fmt"
	"log"
	"regexp"
	"strings"
	"time"

	"goauth/internal/services"
	"goauth/internal/utils"

	"github.com/gin-gonic/gin"
)

var emailRe = regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)

type sendCodeReq struct {
	Email      string `json:"email"`
	Purpose    string `json:"purpose"`
	CaptchaID  string `json:"captcha_id"`
	CaptchaAns string `json:"captcha_answer"`
}

type loginCodeReq struct {
	Email string `json:"email"`
	Code  string `json:"code"`
}

func (h *Handler) SendEmailCode(c *gin.Context) {
	var req sendCodeReq
	if err := c.ShouldBindJSON(&req); err != nil {
		utils.Fail(c, 400, "请求格式无效")
		return
	}
	req.Email = strings.TrimSpace(strings.ToLower(req.Email))
	req.Purpose = strings.TrimSpace(strings.ToLower(req.Purpose))
	req.CaptchaID = strings.TrimSpace(req.CaptchaID)
	req.CaptchaAns = strings.TrimSpace(req.CaptchaAns)

	if !emailRe.MatchString(req.Email) {
		utils.Fail(c, 400, "邮箱格式无效")
		return
	}
	if req.Purpose != "register" && req.Purpose != "login" {
		utils.Fail(c, 400, "用途必须是 register 或 login")
		return
	}

	if h.Cfg.Captcha.Enabled {
		if req.CaptchaID == "" || req.CaptchaAns == "" {
			utils.Fail(c, 400, "请完成图形验证码")
			return
		}
		ok, refreshRequired, err := services.VerifyCaptcha(h.DB, req.CaptchaID, req.CaptchaAns, c.ClientIP())
		if err != nil {
			utils.Fail(c, 500, err.Error())
			return
		}
		if !ok {
			if refreshRequired {
				utils.Fail(c, 429, "失败次数过多，已为您自动刷新验证码，请重试")
				return
			}
			utils.Fail(c, 400, "图形验证码不正确")
			return
		}
	}

	const cooldownSec = 60
	if req.Purpose == "register" {
		if !h.Cfg.Security.AllowRegister {
			utils.Fail(c, 403, "注册已关闭")
			return
		}
		var cnt int
		if err := h.DB.QueryRow(`SELECT COUNT(1) FROM users WHERE email=?`, req.Email).Scan(&cnt); err != nil {
			utils.Fail(c, 500, err.Error())
			return
		}
		if cnt > 0 {
			utils.Fail(c, 400, "邮箱已被注册")
			return
		}
	} else {
		var status int
		err := h.DB.QueryRow(`SELECT status FROM users WHERE email=?`, req.Email).Scan(&status)
		if err == sql.ErrNoRows {
			utils.OK(c, gin.H{"sent": true, "cooldown_seconds": cooldownSec})
			return
		}
		if err != nil {
			utils.Fail(c, 500, err.Error())
			return
		}
		if status != 1 {
			utils.Fail(c, 403, "账号已禁用")
			return
		}
	}

	fp := strings.TrimSpace(c.GetHeader("X-Device-Fingerprint"))
	if fp == "" {
		fp = utils.RandomHex(8) // 降级：用随机值避免全部 IP 共享
	}
	var fpCount int
	if err := h.DB.QueryRow(`SELECT COUNT(1) FROM code_request_logs WHERE fingerprint=? AND created_at >= datetime('now','-10 minutes')`, fp).Scan(&fpCount); err != nil {
		utils.Fail(c, 500, err.Error())
		return
	}
	if fpCount >= 30 {
		utils.Fail(c, 429, "请求过于频繁，请稍后再试")
		return
	}

	var recentCount int
	if err := h.DB.QueryRow(`SELECT COUNT(1) FROM verification_codes WHERE email=? AND purpose=? AND created_at >= datetime('now', ?)`,
		req.Email, req.Purpose, fmt.Sprintf("-%d seconds", cooldownSec)).Scan(&recentCount); err != nil {
		utils.Fail(c, 500, err.Error())
		return
	}
	if recentCount > 0 {
		utils.Fail(c, 429, fmt.Sprintf("请等待 %d 秒后再次发送", cooldownSec))
		return
	}

	tooMany, err := services.TooManyRecentCodes(h.DB, req.Email, c.ClientIP())
	if err != nil {
		utils.Fail(c, 500, err.Error())
		return
	}
	if tooMany {
		utils.Fail(c, 429, "请求过于频繁，请稍后再试")
		return
	}

	code, err := services.GenerateNumericCode(6)
	if err != nil {
		utils.Fail(c, 500, err.Error())
		return
	}
	if err := services.CreateVerificationCode(h.DB, req.Email, req.Purpose, code, c.ClientIP(), 10); err != nil {
		utils.Fail(c, 500, err.Error())
		return
	}
	h.DB.Exec(`INSERT INTO code_request_logs(email,ip,fingerprint,purpose) VALUES(?,?,?,?)`,
		req.Email, c.ClientIP(), fp, req.Purpose)

	emailCfg := h.Cfg.Email
	siteName := h.Cfg.Site.SiteName
	go func() {
		if err := services.SendCodeMail(emailCfg, siteName, req.Email, code, req.Purpose); err != nil {
			log.Printf("[email] 发送失败 to=%s purpose=%s err=%v", req.Email, req.Purpose, err)
		}
	}()
	utils.OK(c, gin.H{"sent": true, "cooldown_seconds": cooldownSec})
}

func (h *Handler) LoginByEmailCode(c *gin.Context) {
	var req loginCodeReq
	if err := c.ShouldBindJSON(&req); err != nil {
		utils.Fail(c, 400, "请求格式无效")
		return
	}
	req.Email = strings.TrimSpace(strings.ToLower(req.Email))
	req.Code = strings.TrimSpace(req.Code)
	if !emailRe.MatchString(req.Email) || req.Code == "" {
		utils.Fail(c, 400, "请输入邮箱和验证码")
		return
	}

	ok, err := services.VerifyCodeOnce(h.DB, req.Email, "login", req.Code, 5)
	if err != nil {
		utils.Fail(c, 500, err.Error())
		return
	}
	if !ok {
		utils.Fail(c, 400, "验证码无效或已过期")
		return
	}

	var id int64
	var username, email, role string
	var status int
	if err := h.DB.QueryRow(`SELECT id,username,email,role,status FROM users WHERE email=?`, req.Email).
		Scan(&id, &username, &email, &role, &status); err == sql.ErrNoRows {
		utils.Fail(c, 404, "用户不存在")
		return
	} else if err != nil {
		utils.Fail(c, 500, err.Error())
		return
	}
	if status != 1 {
		utils.Fail(c, 403, "账号已禁用")
		return
	}

	exp := h.TokenExp
	token, err := utils.GenerateToken(h.PrivateKey, id, username, email, role, h.Cfg.Security.Issuer, exp)
	if err != nil {
		utils.Fail(c, 500, "生成 token 失败")
		return
	}
	h.setAuthCookie(c, token, exp)
	utils.OK(c, gin.H{
		"token":    token,
		"username": username,
		"email":    email,
		"role":     role,
	})
}

func (h *Handler) RegisterWithCode(c *gin.Context) {
	if !h.Cfg.Security.AllowRegister {
		utils.Fail(c, 403, "注册已关闭")
		return
	}
	var req struct {
		Username string `json:"username"`
		Email    string `json:"email"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		utils.Fail(c, 400, "请求格式无效")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	req.Code = strings.TrimSpace(req.Code)

	if !usernameRe.MatchString(req.Username) {
		utils.Fail(c, 400, "用户名只能包含字母、数字、下划线或连字符，长度 3-32")
		return
	}
	if !emailRe.MatchString(req.Email) || len(req.Password) < 6 || req.Code == "" {
		utils.Fail(c, 400, "参数不完整：邮箱/密码（至少6位）/验证码均为必填")
		return
	}

	ok, err := services.VerifyCodeOnce(h.DB, req.Email, "register", req.Code, 5)
	if err != nil {
		utils.Fail(c, 500, err.Error())
		return
	}
	if !ok {
		utils.Fail(c, 400, "邮箱验证码无效或已过期")
		return
	}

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
	newID, _ := res.LastInsertId()

	exp := h.TokenExp
	token, err := utils.GenerateToken(h.PrivateKey, newID, req.Username, req.Email, "user", h.Cfg.Security.Issuer, exp)
	if err != nil {
		utils.Fail(c, 500, "生成 token 失败")
		return
	}
	h.setAuthCookie(c, token, exp)

	// 记录发送注册完成时间（非关键，忽略错误）
	h.DB.Exec(`UPDATE verification_codes SET used=1 WHERE email=? AND purpose='register'`, req.Email)

	utils.OK(c, gin.H{
		"id":       newID,
		"username": req.Username,
		"token":    token,
		"email":    req.Email,
	})
}

// CleanExpiredData 清理过期的验证码和验证码挑战（每小时由后台 goroutine 调用）
func (h *Handler) CleanExpiredData() {
	cutoff := time.Now().Add(-24 * time.Hour).Format(time.RFC3339)
	h.DB.Exec(`DELETE FROM verification_codes WHERE expires_at < ? OR (used=1 AND created_at < ?)`, cutoff, cutoff)
	h.DB.Exec(`DELETE FROM captcha_challenges WHERE expires_at < ? OR (used=1 AND created_at < ?)`, cutoff, cutoff)
	h.DB.Exec(`DELETE FROM code_request_logs WHERE created_at < datetime('now','-1 day')`)
	h.DB.Exec(`DELETE FROM login_attempts WHERE created_at < datetime('now','-7 days')`)
}
