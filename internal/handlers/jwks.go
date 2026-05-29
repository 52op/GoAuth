package handlers

import (
	"strings"

	"goauth/internal/utils"

	"github.com/gin-gonic/gin"
)

func (h *Handler) JWKS(c *gin.Context) {
	c.JSON(200, utils.BuildJWKS(h.PublicKey))
}

func (h *Handler) PublicKeyPEM(c *gin.Context) {
	pem, err := utils.PublicKeyPEM(h.PublicKey)
	if err != nil {
		utils.Fail(c, 500, "获取公钥失败")
		return
	}
	toml := strings.ReplaceAll(strings.TrimRight(pem, "\n"), "\n", "\\n")
	c.String(200, pem+"\n--- TOML 单行格式 ---\n"+toml+"\n")
}
