package handlers

import (
	"goauth/internal/services"
	"goauth/internal/utils"

	"github.com/gin-gonic/gin"
)

type verifyCaptchaReq struct {
	CaptchaID string `json:"captcha_id"`
	Answer    string `json:"answer"`
}

func (h *Handler) GetCaptcha(c *gin.Context) {
	if !h.Cfg.Captcha.Enabled {
		utils.OK(c, gin.H{"captcha_enabled": false})
		return
	}
	mode := services.CaptchaMode(h.Cfg.Captcha.Mode)
	if !mode.IsValid() {
		mode = services.CaptchaModeClickText
	}
	ttl := h.Cfg.Captcha.TTLSeconds
	if ttl <= 0 {
		ttl = 180
	}
	cp, err := services.GenerateCaptcha(h.DB, c.ClientIP(), "send_code", ttl, mode)
	if err != nil {
		utils.Fail(c, 500, err.Error())
		return
	}
	utils.OK(c, gin.H{
		"captcha_enabled": true,
		"captcha_id":      cp.ID,
		"captcha_type":    cp.Type,
		"captcha_base64":  cp.Base64Data,
		"thumb_base64":    cp.ThumbBase64,
		"ttl_seconds":     cp.TTL,
		"hint":            cp.Hint,
		"chars":           cp.Chars,
		"thumb_x":         cp.ThumbX,
		"thumb_y":         cp.ThumbY,
		"thumb_width":     cp.ThumbWidth,
		"thumb_height":    cp.ThumbHeight,
		"angle":           cp.Angle,
		"init_x":          cp.InitX,
		"init_y":          cp.InitY,
	})
}

func (h *Handler) VerifyCaptcha(c *gin.Context) {
	var req verifyCaptchaReq
	if err := c.ShouldBindJSON(&req); err != nil {
		utils.Fail(c, 400, "invalid request")
		return
	}
	ok, refreshRequired, err := services.VerifyCaptchaWithConsume(h.DB, req.CaptchaID, req.Answer, c.ClientIP(), false)
	if err != nil {
		utils.Fail(c, 500, err.Error())
		return
	}
	if !ok {
		if refreshRequired {
			utils.Fail(c, 429, "失败次数过多，已为您自动刷新验证码，请重试")
			return
		}
		utils.Fail(c, 400, "验证码不正确")
		return
	}
	utils.OK(c, gin.H{"verified": true})
}
