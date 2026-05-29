package middleware

import (
	"net/http"

	"goauth/internal/config"

	"github.com/gin-gonic/gin"
)

func DirectAccess(cfg *config.Config) gin.HandlerFunc {
	return func(c *gin.Context) {
		da := cfg.DirectAccess
		if da.Allow {
			c.Next()
			return
		}
		if da.KeyName == "" || da.Key == "" {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"code": 403, "message": "direct access denied"})
			return
		}
		if c.GetHeader(da.KeyName) != da.Key {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"code": 403, "message": "direct access denied"})
			return
		}
		c.Next()
	}
}
