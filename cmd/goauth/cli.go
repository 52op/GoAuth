package main

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"goauth/internal/utils"
)

// cliUpdateAdmin 修改第一个 admin 账号的用户名和/或密码。
// adminName 和 adminPwd 可任意组合，留空表示不修改该字段。
func cliUpdateAdmin(db *sql.DB, adminName, adminPwd string) error {
	adminName = strings.TrimSpace(adminName)
	adminPwd = strings.TrimSpace(adminPwd)

	if adminName == "" && adminPwd == "" {
		return errors.New("请至少提供 -admin 或 -adminpwd 其中一个参数")
	}

	// 找到第一个 admin 账号
	var id int64
	var oldUsername string
	err := db.QueryRow(`SELECT id, username FROM users WHERE role='admin' ORDER BY id LIMIT 1`).
		Scan(&id, &oldUsername)
	if err == sql.ErrNoRows {
		return errors.New("数据库中不存在管理员账号")
	}
	if err != nil {
		return fmt.Errorf("查询管理员失败: %w", err)
	}

	if adminName != "" {
		// 检查新用户名是否已被占用
		var cnt int
		db.QueryRow(`SELECT COUNT(*) FROM users WHERE username=? AND id!=?`, adminName, id).Scan(&cnt)
		if cnt > 0 {
			return fmt.Errorf("用户名 %q 已被其他账号使用", adminName)
		}
		if _, err := db.Exec(`UPDATE users SET username=?, updated_at=CURRENT_TIMESTAMP WHERE id=?`, adminName, id); err != nil {
			return fmt.Errorf("更新用户名失败: %w", err)
		}
		fmt.Printf("✅ 管理员用户名已更新：%s → %s\n", oldUsername, adminName)
	}

	if adminPwd != "" {
		if len(adminPwd) < 6 {
			return errors.New("密码至少需要 6 位")
		}
		hash, err := utils.HashPassword(adminPwd)
		if err != nil {
			return fmt.Errorf("密码哈希失败: %w", err)
		}
		if _, err := db.Exec(`UPDATE users SET password_hash=?, updated_at=CURRENT_TIMESTAMP WHERE id=?`, hash, id); err != nil {
			return fmt.Errorf("更新密码失败: %w", err)
		}
		fmt.Printf("✅ 管理员 %q 密码已更新\n", oldUsername)
	}

	return nil
}

// cliUnlock 清除指定账号的所有登录失败记录，解除限速封锁。
func cliUnlock(db *sql.DB, identifier string) error {
	identifier = strings.ToLower(strings.TrimSpace(identifier))
	if identifier == "" {
		return errors.New("请提供要解锁的账号名或邮箱")
	}

	// 确认账号存在
	var cnt int
	db.QueryRow(`SELECT COUNT(*) FROM users WHERE username=? OR email=?`, identifier, identifier).Scan(&cnt)
	if cnt == 0 {
		return fmt.Errorf("账号 %q 不存在", identifier)
	}

	res, err := db.Exec(
		`DELETE FROM login_attempts WHERE identifier=? AND success=0`,
		identifier,
	)
	if err != nil {
		return fmt.Errorf("解锁失败: %w", err)
	}
	n, _ := res.RowsAffected()
	fmt.Printf("✅ 已清除账号 %q 的 %d 条失败记录，限速已解除\n", identifier, n)
	return nil
}
