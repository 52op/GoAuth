package handlers

import (
	"database/sql"
	"strconv"
	"strings"

	"goauth/internal/utils"

	"github.com/gin-gonic/gin"
)

type userRow struct {
	ID        int64  `json:"id"`
	Username  string `json:"username"`
	Email     string `json:"email"`
	Role      string `json:"role"`
	Status    int    `json:"status"`
	CreatedAt string `json:"created_at"`
}

func (h *Handler) ListUsers(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	perPage, _ := strconv.Atoi(c.DefaultQuery("per_page", "20"))
	if page < 1 {
		page = 1
	}
	if perPage < 1 || perPage > 100 {
		perPage = 20
	}
	offset := (page - 1) * perPage

	var total int
	if err := h.DB.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&total); err != nil {
		utils.Fail(c, 500, "查询失败")
		return
	}

	rows, err := h.DB.Query(
		`SELECT id,username,email,role,status,created_at FROM users ORDER BY id DESC LIMIT ? OFFSET ?`,
		perPage, offset,
	)
	if err != nil {
		utils.Fail(c, 500, "查询失败")
		return
	}
	defer rows.Close()

	var users []userRow
	for rows.Next() {
		var u userRow
		if err := rows.Scan(&u.ID, &u.Username, &u.Email, &u.Role, &u.Status, &u.CreatedAt); err != nil {
			continue
		}
		users = append(users, u)
	}
	if users == nil {
		users = []userRow{}
	}
	utils.OK(c, gin.H{
		"list":     users,
		"total":    total,
		"page":     page,
		"per_page": perPage,
	})
}

type createUserReq struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Password string `json:"password"`
	Role     string `json:"role"`
}

func (h *Handler) CreateUser(c *gin.Context) {
	var req createUserReq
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
		utils.Fail(c, 400, "参数不完整，密码至少6位")
		return
	}
	if req.Role != "admin" {
		req.Role = "user"
	}
	hash, err := utils.HashPassword(req.Password)
	if err != nil {
		utils.Fail(c, 500, "服务器错误")
		return
	}
	res, err := h.DB.Exec(
		`INSERT INTO users(username,email,password_hash,role,status) VALUES(?,?,?,?,1)`,
		req.Username, req.Email, hash, req.Role,
	)
	if err != nil {
		utils.Fail(c, 409, "用户名或邮箱已存在")
		return
	}
	id, _ := res.LastInsertId()
	utils.OK(c, gin.H{"id": id})
}

type updateUserReq struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Role     string `json:"role"`
	Status   *int   `json:"status"`
	Password string `json:"password"`
}

func (h *Handler) UpdateUser(c *gin.Context) {
	id := c.Param("id")
	var req updateUserReq
	if err := c.ShouldBindJSON(&req); err != nil {
		utils.Fail(c, 400, "请求格式无效")
		return
	}

	// 确认用户存在
	var exists int
	h.DB.QueryRow(`SELECT COUNT(*) FROM users WHERE id=?`, id).Scan(&exists)
	if exists == 0 {
		utils.Fail(c, 404, "用户不存在")
		return
	}

	if req.Username != "" {
		newName := strings.TrimSpace(req.Username)
		if !usernameRe.MatchString(newName) {
			utils.Fail(c, 400, "用户名只能包含字母、数字、下划线或连字符，长度 3-32")
			return
		}
		var cnt int
		h.DB.QueryRow(`SELECT COUNT(*) FROM users WHERE username=? AND id!=?`, newName, id).Scan(&cnt)
		if cnt > 0 {
			utils.Fail(c, 409, "用户名已被占用")
			return
		}
		if _, err := h.DB.Exec(`UPDATE users SET username=?,updated_at=CURRENT_TIMESTAMP WHERE id=?`, newName, id); err != nil {
			utils.Fail(c, 500, "更新用户名失败")
			return
		}
	}
	if req.Email != "" {
		newEmail := strings.ToLower(strings.TrimSpace(req.Email))
		var cnt int
		h.DB.QueryRow(`SELECT COUNT(*) FROM users WHERE email=? AND id!=?`, newEmail, id).Scan(&cnt)
		if cnt > 0 {
			utils.Fail(c, 409, "邮箱已被占用")
			return
		}
		if _, err := h.DB.Exec(`UPDATE users SET email=?,updated_at=CURRENT_TIMESTAMP WHERE id=?`, newEmail, id); err != nil {
			utils.Fail(c, 500, "更新邮箱失败")
			return
		}
	}
	if req.Role == "admin" || req.Role == "user" {
		if _, err := h.DB.Exec(`UPDATE users SET role=?,updated_at=CURRENT_TIMESTAMP WHERE id=?`, req.Role, id); err != nil {
			utils.Fail(c, 500, "更新角色失败")
			return
		}
	}
	if req.Status != nil {
		if _, err := h.DB.Exec(`UPDATE users SET status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?`, *req.Status, id); err != nil {
			utils.Fail(c, 500, "更新状态失败")
			return
		}
	}
	if len(req.Password) >= 6 {
		hash, err := utils.HashPassword(req.Password)
		if err != nil {
			utils.Fail(c, 500, "密码处理失败")
			return
		}
		if _, err := h.DB.Exec(`UPDATE users SET password_hash=?,updated_at=CURRENT_TIMESTAMP WHERE id=?`, hash, id); err != nil {
			utils.Fail(c, 500, "更新密码失败")
			return
		}
	}
	utils.OK(c, nil)
}

func (h *Handler) DeleteUser(c *gin.Context) {
	id := c.Param("id")
	// 不允许删除自己
	if selfID := c.GetInt64("user_id"); selfID > 0 {
		var targetID int64
		h.DB.QueryRow(`SELECT id FROM users WHERE id=?`, id).Scan(&targetID)
		if targetID == selfID {
			utils.Fail(c, 400, "不能删除自己的账号")
			return
		}
	}

	// 查出邮箱和用户名，用于级联清理
	var email, username string
	h.DB.QueryRow(`SELECT email, username FROM users WHERE id=?`, id).Scan(&email, &username)

	res, err := h.DB.Exec(`DELETE FROM users WHERE id=?`, id)
	if err != nil {
		utils.Fail(c, 500, "删除失败")
		return
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		utils.Fail(c, 404, "用户不存在")
		return
	}

	// 级联清理
	if email != "" {
		h.DB.Exec(`DELETE FROM verification_codes WHERE email=?`, email)
		h.DB.Exec(`DELETE FROM code_request_logs WHERE email=?`, email)
		h.DB.Exec(`DELETE FROM login_attempts WHERE identifier=?`, email)
	}
	if username != "" {
		h.DB.Exec(`DELETE FROM login_attempts WHERE identifier=?`, strings.ToLower(username))
	}

	utils.OK(c, nil)
}

func (h *Handler) ResetPassword(c *gin.Context) {
	id := c.Param("id")
	var body struct {
		Password string `json:"password"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || len(body.Password) < 6 {
		utils.Fail(c, 400, "新密码至少6位")
		return
	}
	hash, err := utils.HashPassword(body.Password)
	if err != nil {
		utils.Fail(c, 500, "服务器错误")
		return
	}
	res, _ := h.DB.Exec(`UPDATE users SET password_hash=?,updated_at=CURRENT_TIMESTAMP WHERE id=?`, hash, id)
	n, _ := res.RowsAffected()
	if n == 0 {
		utils.Fail(c, 404, "用户不存在")
		return
	}
	utils.OK(c, nil)
}

func (h *Handler) GetUser(c *gin.Context) {
	id := c.Param("id")
	var u userRow
	err := h.DB.QueryRow(`SELECT id,username,email,role,status,created_at FROM users WHERE id=?`, id).
		Scan(&u.ID, &u.Username, &u.Email, &u.Role, &u.Status, &u.CreatedAt)
	if err == sql.ErrNoRows {
		utils.Fail(c, 404, "用户不存在")
		return
	}
	if err != nil {
		utils.Fail(c, 500, "查询失败")
		return
	}
	utils.OK(c, u)
}

func (h *Handler) UnlockUser(c *gin.Context) {
	id := c.Param("id")
	var email, username string
	if err := h.DB.QueryRow(`SELECT email,username FROM users WHERE id=?`, id).Scan(&email, &username); err == sql.ErrNoRows {
		utils.Fail(c, 404, "用户不存在")
		return
	}

	h.DB.Exec(`DELETE FROM login_attempts WHERE (identifier=? OR identifier=?) AND success=0`, email, strings.ToLower(username))
	utils.OK(c, gin.H{"unlocked": true})
}
