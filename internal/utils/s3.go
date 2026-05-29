package utils

import (
	"bytes"
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"goauth/internal/config"
)
func newS3Client(cfg config.StorageConfig) *s3.Client {
	region := cfg.Region
	if region == "" {
		region = "auto"
	}
	opts := s3.Options{
		Region:      region,
		Credentials: aws.NewCredentialsCache(credentials.NewStaticCredentialsProvider(cfg.AccessKey, cfg.SecretKey, "")),
	}
	if cfg.Endpoint != "" {
		opts.BaseEndpoint = aws.String(cfg.Endpoint)
		opts.UsePathStyle = true
	}
	return s3.New(opts)
}

// UploadAvatar 上传头像文件到 S3，返回可访问的 URL
func UploadAvatar(cfg config.StorageConfig, key string, data []byte, contentType string) (string, error) {
	client := newS3Client(cfg)
	_, err := client.PutObject(context.Background(), &s3.PutObjectInput{
		Bucket:      aws.String(cfg.Bucket),
		Key:         aws.String(key),
		Body:        bytes.NewReader(data),
		ContentType: aws.String(contentType),
	})
	if err != nil {
		return "", fmt.Errorf("S3 上传失败: %w", err)
	}
	return avatarURL(cfg, key), nil
}

// DeleteOldAvatar 从 S3 删除旧头像对象（key 从 URL 中提取）
func DeleteOldAvatar(cfg config.StorageConfig, oldURL string) {
	key := extractKey(cfg, oldURL)
	if key == "" {
		return
	}
	client := newS3Client(cfg)
	client.DeleteObject(context.Background(), &s3.DeleteObjectInput{
		Bucket: aws.String(cfg.Bucket),
		Key:    aws.String(key),
	})
}

// avatarURL 根据 CustomDomain 或 Endpoint+Bucket 拼接头像 URL
func avatarURL(cfg config.StorageConfig, key string) string {
	if cfg.CustomDomain != "" {
		return strings.TrimRight(cfg.CustomDomain, "/") + "/" + key
	}
	if cfg.Endpoint != "" {
		return strings.TrimRight(cfg.Endpoint, "/") + "/" + cfg.Bucket + "/" + key
	}
	return key
}

// extractKey 从已知 URL 反向提取 S3 key（用于删除旧头像）
func extractKey(cfg config.StorageConfig, fileURL string) string {
	if fileURL == "" {
		return ""
	}
	prefix := ""
	if cfg.CustomDomain != "" {
		prefix = strings.TrimRight(cfg.CustomDomain, "/") + "/"
	} else if cfg.Endpoint != "" {
		prefix = strings.TrimRight(cfg.Endpoint, "/") + "/" + cfg.Bucket + "/"
	}
	if prefix == "" || !strings.HasPrefix(fileURL, prefix) {
		return ""
	}
	return fileURL[len(prefix):]
}
