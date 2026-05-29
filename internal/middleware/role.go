package middleware

import "github.com/gin-gonic/gin"

func RequireAdmin() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.GetString("role") != "admin" {
			c.AbortWithStatusJSON(403, gin.H{"code": 403, "message": "forbidden"})
			return
		}
		c.Next()
	}
}
