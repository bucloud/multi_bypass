package core

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

const defaultMaxLogBytes = 5 * 1024 * 1024

var (
	logMu    sync.Mutex
	logBuf   []string
	logBytes int
)

func maxLogLimitBytes() int {
	mb := GetTuningConfig().MaxLogMB
	if mb <= 0 {
		return defaultMaxLogBytes
	}
	return mb * 1024 * 1024
}

func Logf(format string, args ...any) {
	msg := fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
	limit := maxLogLimitBytes()
	msgLen := len(msg) + 1

	logMu.Lock()
	defer logMu.Unlock()
	logBuf = append(logBuf, msg)
	logBytes += msgLen
	for len(logBuf) > 1 && logBytes > limit {
		logBytes -= len(logBuf[0]) + 1
		logBuf[0] = ""
		logBuf = logBuf[1:]
	}
	// 压缩底层切片避免长期运行后底层数组头部残留
	if cap(logBuf) > 256 && len(logBuf)*2 < cap(logBuf) {
		trimmed := make([]string, len(logBuf))
		copy(trimmed, logBuf)
		logBuf = trimmed
	}
}

func DumpLogs() string {
	logMu.Lock()
	defer logMu.Unlock()
	return strings.Join(logBuf, "\n")
}

func ClearLogs() {
	logMu.Lock()
	defer logMu.Unlock()
	logBuf = nil
	logBytes = 0
}
