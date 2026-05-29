package handlers

import (
	"context"
	"strings"
	"time"

	"goauth/internal/config"
	"goauth/internal/services"
	"goauth/internal/utils"

	"github.com/aws/aws-sdk-go-v2/aws"
	awscreds "github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/gin-gonic/gin"
)

func (h *Handler) GetSettings(c *gin.Context) {
	utils.OK(c, gin.H{
		"email": gin.H{
			"host":     h.Cfg.Email.Host,
			"port":     h.Cfg.Email.Port,
			"username": h.Cfg.Email.Username,
			"from":     h.Cfg.Email.From,
			"tls":      h.Cfg.Email.TLS,
		},
		"captcha": gin.H{
			"enabled":     h.Cfg.Captcha.Enabled,
			"mode":        h.Cfg.Captcha.Mode,
			"ttl_seconds": h.Cfg.Captcha.TTLSeconds,
		},
		"security": gin.H{
			"allow_register": h.Cfg.Security.AllowRegister,
			"token_expiry":   h.Cfg.Security.TokenExpiry,
		},
		"rate_limit": gin.H{
			"enabled":         h.Cfg.RateLimit.Enabled,
			"max_attempts":    h.Cfg.RateLimit.MaxAttempts,
			"window_minutes":  h.Cfg.RateLimit.WindowMinutes,
			"lockout_minutes": h.Cfg.RateLimit.LockoutMinutes,
			"ip_max_attempts": h.Cfg.RateLimit.IPMaxAttempts,
		},
		"direct_access": gin.H{
			"allow":    h.Cfg.DirectAccess.Allow,
			"key_name": h.Cfg.DirectAccess.KeyName,
			"key":      h.Cfg.DirectAccess.Key,
		},
		"site": gin.H{
			"site_name":  h.Cfg.Site.SiteName,
			"description": h.Cfg.Site.Description,
			"keywords":   h.Cfg.Site.Keywords,
			"footer":     h.Cfg.Site.Footer,
		},
		"storage": gin.H{
			"enabled":       h.Cfg.Storage.Enabled,
			"endpoint":      h.Cfg.Storage.Endpoint,
			"access_key":    h.Cfg.Storage.AccessKey,
			"bucket":        h.Cfg.Storage.Bucket,
			"region":        h.Cfg.Storage.Region,
			"custom_domain": h.Cfg.Storage.CustomDomain,
		},
	})
}

type settingsReq struct {
	Email struct {
		Host     string `json:"host"`
		Port     int    `json:"port"`
		Username string `json:"username"`
		From     string `json:"from"`
		TLS      bool   `json:"tls"`
		Password string `json:"password"`
	} `json:"email"`
	Captcha struct {
		Enabled    bool   `json:"enabled"`
		Mode       string `json:"mode"`
		TTLSeconds int    `json:"ttl_seconds"`
	} `json:"captcha"`
	Security struct {
		AllowRegister bool   `json:"allow_register"`
		TokenExpiry   string `json:"token_expiry"`
	} `json:"security"`
	RateLimit struct {
		Enabled        bool `json:"enabled"`
		MaxAttempts    int  `json:"max_attempts"`
		WindowMinutes  int  `json:"window_minutes"`
		LockoutMinutes int  `json:"lockout_minutes"`
		IPMaxAttempts  int  `json:"ip_max_attempts"`
	} `json:"rate_limit"`
	DirectAccess struct {
		Allow   bool   `json:"allow"`
		KeyName string `json:"key_name"`
		Key     string `json:"key"`
	} `json:"direct_access"`
	Site struct {
		SiteName    string `json:"site_name"`
		Description string `json:"description"`
		Keywords    string `json:"keywords"`
		Footer      string `json:"footer"`
	} `json:"site"`
	Storage struct {
		Enabled      bool   `json:"enabled"`
		Endpoint     string `json:"endpoint"`
		AccessKey    string `json:"access_key"`
		SecretKey    string `json:"secret_key"`
		Bucket       string `json:"bucket"`
		Region       string `json:"region"`
		CustomDomain string `json:"custom_domain"`
	} `json:"storage"`
}

var validCaptchaModes = map[string]bool{
	"click_text": true, "click_shape": true,
	"slide": true, "drag": true, "rotate": true, "random": true,
}

func (h *Handler) UpdateSettings(c *gin.Context) {
	var req settingsReq
	if err := c.ShouldBindJSON(&req); err != nil {
		utils.Fail(c, 400, "请求格式无效")
		return
	}

	h.Cfg.Email.Host = strings.TrimSpace(req.Email.Host)
	if req.Email.Port > 0 {
		h.Cfg.Email.Port = req.Email.Port
	}
	h.Cfg.Email.Username = strings.TrimSpace(req.Email.Username)
	h.Cfg.Email.From = strings.TrimSpace(req.Email.From)
	h.Cfg.Email.TLS = req.Email.TLS
	if pw := strings.TrimSpace(req.Email.Password); pw != "" {
		h.Cfg.Email.Password = pw
	}

	h.Cfg.Captcha.Enabled = req.Captcha.Enabled
	if mode := strings.TrimSpace(req.Captcha.Mode); validCaptchaModes[mode] {
		h.Cfg.Captcha.Mode = mode
	}
	if req.Captcha.TTLSeconds > 0 {
		h.Cfg.Captcha.TTLSeconds = req.Captcha.TTLSeconds
	}

	h.Cfg.Security.AllowRegister = req.Security.AllowRegister
	if exp := strings.TrimSpace(req.Security.TokenExpiry); exp != "" {
		h.Cfg.Security.TokenExpiry = exp
	}

	h.Cfg.RateLimit.Enabled = req.RateLimit.Enabled
	if req.RateLimit.MaxAttempts > 0 {
		h.Cfg.RateLimit.MaxAttempts = req.RateLimit.MaxAttempts
	}
	if req.RateLimit.WindowMinutes > 0 {
		h.Cfg.RateLimit.WindowMinutes = req.RateLimit.WindowMinutes
	}
	if req.RateLimit.LockoutMinutes > 0 {
		h.Cfg.RateLimit.LockoutMinutes = req.RateLimit.LockoutMinutes
	}
	if req.RateLimit.IPMaxAttempts > 0 {
		h.Cfg.RateLimit.IPMaxAttempts = req.RateLimit.IPMaxAttempts
	}

	h.Cfg.DirectAccess.Allow = req.DirectAccess.Allow
	if kn := strings.TrimSpace(req.DirectAccess.KeyName); kn != "" {
		h.Cfg.DirectAccess.KeyName = kn
	}
	if k := strings.TrimSpace(req.DirectAccess.Key); k != "" {
		h.Cfg.DirectAccess.Key = k
	}

	h.Cfg.Storage.Enabled = req.Storage.Enabled
	if ep := strings.TrimSpace(req.Storage.Endpoint); ep != "" {
		h.Cfg.Storage.Endpoint = ep
	}
	if ak := strings.TrimSpace(req.Storage.AccessKey); ak != "" {
		h.Cfg.Storage.AccessKey = ak
	}
	if sk := strings.TrimSpace(req.Storage.SecretKey); sk != "" {
		h.Cfg.Storage.SecretKey = sk
	}
	if b := strings.TrimSpace(req.Storage.Bucket); b != "" {
		h.Cfg.Storage.Bucket = b
	}
	if r := strings.TrimSpace(req.Storage.Region); r != "" {
		h.Cfg.Storage.Region = r
	}
	h.Cfg.Storage.CustomDomain = strings.TrimSpace(req.Storage.CustomDomain)

	h.Cfg.Site.SiteName = strings.TrimSpace(req.Site.SiteName)
	if h.Cfg.Site.SiteName == "" {
		h.Cfg.Site.SiteName = "GoAuth"
	}
	h.Cfg.Site.Description = strings.TrimSpace(req.Site.Description)
	h.Cfg.Site.Keywords = strings.TrimSpace(req.Site.Keywords)
	h.Cfg.Site.Footer = req.Site.Footer

	if err := config.Save(h.CfgPath, *h.Cfg); err != nil {
		utils.Fail(c, 500, "保存配置失败："+err.Error())
		return
	}
	if exp, err := time.ParseDuration(h.Cfg.Security.TokenExpiry); err == nil {
		h.TokenExp = exp
	}
	utils.OK(c, gin.H{"saved": true})
}

func (h *Handler) TestEmail(c *gin.Context) {
	var body struct {
		To string `json:"to"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.Fail(c, 400, "请求格式无效")
		return
	}
	body.To = strings.TrimSpace(body.To)
	if body.To == "" {
		utils.Fail(c, 400, "收件地址不能为空")
		return
	}
	siteName := h.Cfg.Site.SiteName
	if siteName == "" {
		siteName = "GoAuth"
	}
	if err := services.SendMail(h.Cfg.Email, body.To, siteName+" 邮件测试", "这是一封来自 "+siteName+" 的测试邮件，收到说明邮件配置正确。"); err != nil {
		utils.Fail(c, 500, "发送失败："+err.Error())
		return
	}
	utils.OK(c, gin.H{"sent": true})
}

func (h *Handler) TestS3(c *gin.Context) {
	st := h.Cfg.Storage
	if st.Endpoint == "" || st.AccessKey == "" || st.SecretKey == "" || st.Bucket == "" {
		utils.Fail(c, 400, "请先填写完整的 S3 配置")
		return
	}
	region := st.Region
	if region == "" {
		region = "auto"
	}
	opts := s3.Options{
		Region:      region,
		Credentials: aws.NewCredentialsCache(awscreds.NewStaticCredentialsProvider(st.AccessKey, st.SecretKey, "")),
	}
	if st.Endpoint != "" {
		opts.BaseEndpoint = aws.String(st.Endpoint)
		opts.UsePathStyle = true
	}
	client := s3.New(opts)
	_, err := client.ListObjectsV2(context.Background(), &s3.ListObjectsV2Input{
		Bucket:  aws.String(st.Bucket),
		MaxKeys: aws.Int32(1),
	})
	if err != nil {
		utils.Fail(c, 500, "连接失败："+err.Error())
		return
	}
	utils.OK(c, gin.H{"ok": true, "message": "连接成功，Bucket 可访问"})
}
