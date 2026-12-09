package core

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

var (
	logMu  sync.Mutex
	logBuf []string
)

func Logf(format string, args ...any) {
	msg := fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
	logMu.Lock()
	defer logMu.Unlock()
	logBuf = append(logBuf, msg)
	if len(logBuf) > 300 {
		logBuf = logBuf[len(logBuf)-300:]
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
}
