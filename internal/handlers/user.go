package handlers

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"goauth/internal/config"
	"goauth/internal/services"
	"goauth/internal/utils"

	"github.com/gin-gonic/gin"
)

type changePwdReq struct {
	OldPassword string `json:"old_password"`
	NewPassword string `json:"new_password"`
}

func (h *Handler) ChangePassword(c *gin.Context) {
	var req changePwdReq
	if err := c.ShouldBindJSON(&req); err != nil {
		utils.Fail(c, 400, "请求格式无效")
		return
	}
	if len(req.NewPassword) < 6 {
		utils.Fail(c, 400, "新密码至少6位")
		return
	}
	uid := c.GetInt64("user_id")

	var hash string
	if err := h.DB.QueryRow(`SELECT password_hash FROM users WHERE id=?`, uid).Scan(&hash); err != nil {
		utils.Fail(c, 500, "服务器错误")
		return
	}
	if !utils.VerifyPassword(hash, req.OldPassword) {
		utils.Fail(c, 400, "旧密码不正确")
		return
	}
	newHash, err := utils.HashPassword(req.NewPassword)
	if err != nil {
		utils.Fail(c, 500, "服务器错误")
		return
	}
	_, err = h.DB.Exec(`UPDATE users SET password_hash=?,updated_at=CURRENT_TIMESTAMP WHERE id=?`, newHash, uid)
	if err != nil {
		utils.Fail(c, 500, "修改失败")
		return
	}
	utils.OK(c, nil)
}

func (h *Handler) UpdateAvatar(c *gin.Context) {
	uid := c.GetInt64("user_id")
	email := c.GetString("email")

	var newAvatarURL string

	// 方式 A：JSON body { "url": "..." }
	contentType := c.GetHeader("Content-Type")
	if strings.Contains(contentType, "application/json") {
		var body struct {
			URL string `json:"url"`
		}
		if err := c.ShouldBindJSON(&body); err != nil || body.URL == "" {
			utils.Fail(c, 400, "请提供有效的图片 URL")
			return
		}
		if _, err := url.ParseRequestURI(body.URL); err != nil {
			utils.Fail(c, 400, "URL 格式无效")
			return
		}
		newAvatarURL = body.URL
	} else {
		// 方式 B：multipart form file
		if !h.Cfg.Storage.Enabled {
			utils.Fail(c, 503, "对象存储未配置，请使用 URL 方式设置头像")
			return
		}
		file, header, err := c.Request.FormFile("file")
		if err != nil {
			utils.Fail(c, 400, "请上传文件或提供图片 URL")
			return
		}
		defer file.Close()

		ext := strings.ToLower(header.Filename[strings.LastIndex(header.Filename, ".")+1:])
		allowed := map[string]bool{"jpg": true, "jpeg": true, "png": true, "gif": true, "webp": true}
		if !allowed[ext] {
			utils.Fail(c, 400, "仅支持 jpg/jpeg/png/gif/webp 格式")
			return
		}

		data := make([]byte, header.Size)
		if _, err := file.Read(data); err != nil {
			utils.Fail(c, 500, "读取文件失败")
			return
		}

		safeName := strings.NewReplacer("@", "_", ".", "_").Replace(strings.ToLower(email))
		key := fmt.Sprintf("avatars/%s_%s.%s", safeName, time.Now().Format("20060102150405"), ext)

		contentTypeStr := header.Header.Get("Content-Type")
		if contentTypeStr == "" {
			contentTypeStr = "image/" + ext
		}

		// 上传前读取旧头像 URL，稍后删除旧 S3 对象
		var oldAvatarURL string
		h.DB.QueryRow(`SELECT COALESCE(avatar_url,'') FROM users WHERE id=?`, uid).Scan(&oldAvatarURL)

		newURL, err := utils.UploadAvatar(h.Cfg.Storage, key, data, contentTypeStr)
		if err != nil {
			utils.Fail(c, 500, "上传失败："+err.Error())
			return
		}
		newAvatarURL = newURL

		// 异步删除旧 S3 对象
		if oldAvatarURL != "" {
			storageCfg := h.Cfg.Storage
			go func(cfg config.StorageConfig, oldURL string) {
				utils.DeleteOldAvatar(cfg, oldURL)
			}(storageCfg, oldAvatarURL)
		}
	}

	if _, err := h.DB.Exec(`UPDATE users SET avatar_url=?,updated_at=CURRENT_TIMESTAMP WHERE id=?`, newAvatarURL, uid); err != nil {
		utils.Fail(c, 500, "保存失败")
		return
	}
	utils.OK(c, gin.H{"avatar_url": newAvatarURL})
}

func (h *Handler) SendChangeEmailCode(c *gin.Context) {
	uid := c.GetInt64("user_id")

	var body struct {
		NewEmail string `json:"new_email"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.Fail(c, 400, "请求格式无效")
		return
	}
	body.NewEmail = strings.TrimSpace(strings.ToLower(body.NewEmail))
	if !emailRe.MatchString(body.NewEmail) {
		utils.Fail(c, 400, "邮箱格式无效")
		return
	}

	// 检查新邮箱未被其他账号占用
	var cnt int
	if err := h.DB.QueryRow(`SELECT COUNT(1) FROM users WHERE email=? AND id!=?`, body.NewEmail, uid).Scan(&cnt); err != nil {
		utils.Fail(c, 500, err.Error())
		return
	}
	if cnt > 0 {
		utils.Fail(c, 409, "该邮箱已被其他账号使用")
		return
	}

	const cooldownSec = 60
	var recentCnt int
	if err := h.DB.QueryRow(`SELECT COUNT(1) FROM verification_codes WHERE email=? AND purpose='change_email' AND created_at >= datetime('now',?)`,
		body.NewEmail, fmt.Sprintf("-%d seconds", cooldownSec)).Scan(&recentCnt); err != nil {
		utils.Fail(c, 500, err.Error())
		return
	}
	if recentCnt > 0 {
		utils.Fail(c, 429, fmt.Sprintf("请等待 %d 秒后再次发送", cooldownSec))
		return
	}

	code, err := services.GenerateNumericCode(6)
	if err != nil {
		utils.Fail(c, 500, err.Error())
		return
	}
	if err := services.CreateVerificationCode(h.DB, body.NewEmail, "change_email", code, c.ClientIP(), 10); err != nil {
		utils.Fail(c, 500, err.Error())
		return
	}

	emailCfg := h.Cfg.Email
	siteName := h.Cfg.Site.SiteName
	go func() {
		services.SendCodeMail(emailCfg, siteName, body.NewEmail, code, "change_email")
	}()

	utils.OK(c, gin.H{"sent": true, "cooldown_seconds": cooldownSec})
}

func (h *Handler) ConfirmChangeEmail(c *gin.Context) {
	uid := c.GetInt64("user_id")

	var body struct {
		NewEmail string `json:"new_email"`
		Code     string `json:"code"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.Fail(c, 400, "请求格式无效")
		return
	}
	body.NewEmail = strings.TrimSpace(strings.ToLower(body.NewEmail))
	body.Code = strings.TrimSpace(body.Code)
	if !emailRe.MatchString(body.NewEmail) || body.Code == "" {
		utils.Fail(c, 400, "请填写新邮箱和验证码")
		return
	}

	// 再次检查邮箱未被占用
	var cnt int
	if err := h.DB.QueryRow(`SELECT COUNT(1) FROM users WHERE email=? AND id!=?`, body.NewEmail, uid).Scan(&cnt); err != nil {
		utils.Fail(c, 500, err.Error())
		return
	}
	if cnt > 0 {
		utils.Fail(c, 409, "该邮箱已被其他账号使用")
		return
	}

	ok, err := services.VerifyCodeOnce(h.DB, body.NewEmail, "change_email", body.Code, 5)
	if err != nil {
		utils.Fail(c, 500, err.Error())
		return
	}
	if !ok {
		utils.Fail(c, 400, "验证码无效或已过期")
		return
	}

	var curEmail string
	h.DB.QueryRow(`SELECT email FROM users WHERE id=?`, uid).Scan(&curEmail)
	if _, err := h.DB.Exec(`UPDATE users SET email=?,updated_at=CURRENT_TIMESTAMP WHERE id=?`, body.NewEmail, uid); err != nil {
		utils.Fail(c, 500, "更新失败")
		return
	}

	utils.OK(c, gin.H{"new_email": body.NewEmail})
}
