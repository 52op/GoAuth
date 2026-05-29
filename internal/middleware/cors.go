package middleware

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

func CORS(allowedOrigins []string) gin.HandlerFunc {
	originSet := make(map[string]struct{}, len(allowedOrigins))
	for _, o := range allowedOrigins {
		originSet[o] = struct{}{}
	}
	allowAll := len(allowedOrigins) == 0

	return func(c *gin.Context) {
		origin := c.GetHeader("Origin")
		if origin != "" {
			if allowAll || isAllowed(origin, originSet) {
				c.Header("Access-Control-Allow-Origin", origin)
			}
		}
		c.Header("Access-Control-Allow-Credentials", "true")
		c.Header("Access-Control-Allow-Methods", "GET,POST,PUT,DELETE,OPTIONS")
		c.Header("Access-Control-Allow-Headers", "Content-Type,Authorization")
		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(204)
			return
		}
		c.Next()
	}
}

func isAllowed(origin string, set map[string]struct{}) bool {
	if _, ok := set[origin]; ok {
		return true
	}
	for o := range set {
		// 支持通配符子域，如 *.sztcrs.com 或 https://*.sztcrs.com
		idx := strings.Index(o, "*.")
		if idx == -1 {
			continue
		}
		suffix := o[idx+1:] // ".it0731.cn"
		originHost := origin
		if i := strings.Index(originHost, "://"); i != -1 {
			originHost = originHost[i+3:]
		}
		if strings.HasSuffix(originHost, suffix) {
			return true
		}
	}
	return false
}
