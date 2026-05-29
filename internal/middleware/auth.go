package middleware

import (
	"crypto/rsa"
	"strings"

	"goauth/internal/utils"

	"github.com/gin-gonic/gin"
)

// RequireAuth 验证 Bearer token 或 Cookie（优先 Bearer）
func RequireAuth(pub *rsa.PublicKey, cookieName string) gin.HandlerFunc {
	return func(c *gin.Context) {
		var tokenStr string

		// 优先从 Authorization header 读取
		if auth := c.GetHeader("Authorization"); strings.HasPrefix(auth, "Bearer ") {
			tokenStr = strings.TrimPrefix(auth, "Bearer ")
		} else if cookie, err := c.Cookie(cookieName); err == nil {
			tokenStr = cookie
		}

		if tokenStr == "" {
			c.AbortWithStatusJSON(401, gin.H{"code": 401, "message": "unauthorized"})
			return
		}

		claims, err := utils.ParseToken(pub, strings.TrimSpace(tokenStr))
		if err != nil {
			c.AbortWithStatusJSON(401, gin.H{"code": 401, "message": "invalid token"})
			return
		}

		c.Set("user_id", claims.UserID)
		c.Set("username", claims.Username)
		c.Set("email", claims.Email)
		c.Set("role", claims.Role)
		c.Set("raw_token", tokenStr)
		c.Next()
	}
}
