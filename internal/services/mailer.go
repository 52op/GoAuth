package services

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/smtp"
	"strings"
	"time"

	"goauth/internal/config"
)

const (
	smtpConnectTimeout = 10 * time.Second
	smtpOpTimeout      = 20 * time.Second
)

func buildMIMEMessage(from, to, subject, text string) []byte {
	return []byte("To: " + to + "\r\n" +
		"From: " + from + "\r\n" +
		"Subject: " + subject + "\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=UTF-8\r\n\r\n" +
		text + "\r\n")
}

func SendMail(cfg config.EmailConfig, to, subject, body string) error {
	if cfg.Host == "" {
		return fmt.Errorf("邮件服务器未配置")
	}
	from := cfg.From
	if from == "" {
		from = cfg.Username
	}
	msg := buildMIMEMessage(from, to, subject, body)
	addr := fmt.Sprintf("%s:%d", cfg.Host, cfg.Port)

	dialer := &net.Dialer{Timeout: smtpConnectTimeout}

	if cfg.TLS {
		tlsCfg := &tls.Config{ServerName: cfg.Host}
		conn, err := tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
		if err != nil {
			return fmt.Errorf("TLS 连接失败: %w", err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(smtpOpTimeout))
		client, err := smtp.NewClient(conn, cfg.Host)
		if err != nil {
			return fmt.Errorf("SMTP 客户端失败: %w", err)
		}
		defer client.Close()
		if err := client.Auth(smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.Host)); err != nil {
			return fmt.Errorf("SMTP 认证失败: %w", err)
		}
		if err := client.Mail(from); err != nil {
			return err
		}
		if err := client.Rcpt(to); err != nil {
			return err
		}
		w, err := client.Data()
		if err != nil {
			return err
		}
		if _, err := w.Write(msg); err != nil {
			return err
		}
		return w.Close()
	}

	// STARTTLS
	conn, err := dialer.Dial("tcp", addr)
	if err != nil {
		return fmt.Errorf("连接失败: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(smtpOpTimeout))
	client, err := smtp.NewClient(conn, cfg.Host)
	if err != nil {
		return fmt.Errorf("SMTP 客户端失败: %w", err)
	}
	defer client.Close()
	if ok, _ := client.Extension("STARTTLS"); ok {
		tlsCfg := &tls.Config{ServerName: cfg.Host}
		if err := client.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("STARTTLS 失败: %w", err)
		}
	}
	if err := client.Auth(smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.Host)); err != nil {
		return fmt.Errorf("SMTP 认证失败: %w", err)
	}
	if err := client.Mail(from); err != nil {
		return err
	}
	if err := client.Rcpt(to); err != nil {
		return err
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	return w.Close()
}

func SendCodeMail(cfg config.EmailConfig, siteName, to, code, purpose string) error {
	if siteName == "" {
		siteName = "GoAuth"
	}
	purposeText := map[string]string{
		"register":     "注册",
		"login":        "登录",
		"change_email": "修改邮箱",
	}
	purposeName := purposeText[strings.ToLower(purpose)]
	if purposeName == "" {
		purposeName = purpose
	}
	subject := fmt.Sprintf("%s验证码：%s", purposeName, code)
	body := fmt.Sprintf("你好，\n\n你的%s验证码是：\n\n    %s\n\n10 分钟内有效，请勿泄露给他人。\n\n若非本人操作，请忽略此邮件。\n\n--\n%s", purposeName, code, siteName)
	return SendMail(cfg, to, subject, body)
}
