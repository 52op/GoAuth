package utils

import (
	"fmt"
	"io"
	"log"
	"os"
	"sync"
	"time"
)

// DailyRotateWriter 按天滚动写入日志文件，线程安全。
type DailyRotateWriter struct {
	mu      sync.Mutex
	dir     string
	curDay  string
	file    *os.File
}

func NewDailyRotateWriter(dir string) (*DailyRotateWriter, error) {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, fmt.Errorf("创建日志目录失败: %w", err)
	}
	w := &DailyRotateWriter{dir: dir}
	if err := w.rotate(time.Now()); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *DailyRotateWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := time.Now()
	day := now.Format("2006-01-02")
	if day != w.curDay {
		if err := w.rotate(now); err != nil {
			return 0, err
		}
	}
	return w.file.Write(p)
}

func (w *DailyRotateWriter) rotate(t time.Time) error {
	if w.file != nil {
		w.file.Close()
	}
	day := t.Format("2006-01-02")
	path := fmt.Sprintf("%s/%s.log", w.dir, day)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return fmt.Errorf("打开日志文件失败: %w", err)
	}
	w.file = f
	w.curDay = day
	return nil
}

// InitLogger 初始化日志输出，返回 (writer, ginAccessEnabled)。
// level: debug/info → gin 访问日志开启；warn/error → 仅写应用日志，关闭 gin 访问日志。
func InitLogger(dir string, level string) (io.Writer, bool, error) {
	w, err := NewDailyRotateWriter(dir)
	if err != nil {
		return nil, false, err
	}

	// go log 包同时写文件
	log.SetOutput(io.MultiWriter(os.Stderr, w))
	log.SetFlags(log.Ldate | log.Ltime)

	ginAccess := level == "" || level == "debug" || level == "info"
	return w, ginAccess, nil
}
