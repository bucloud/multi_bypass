package core

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// RuleSetSyncEntry 记录单个在线规则集的拉取与缓存状态
type RuleSetSyncEntry struct {
	URL         string `json:"url"`
	CIDRCount   int    `json:"cidr_count"`
	DomainCount int    `json:"domain_count"`
	FromCache   bool   `json:"from_cache"`
	LastSyncSec int64  `json:"last_sync_sec"`
	LastError   string `json:"last_error,omitempty"`
}

// ParseRuleSetText 解析轻量纯文本规则集（兼容裸 CIDR/域名、# 注释以及 Clash/Surge 风格的 IP-CIDR / DOMAIN-SUFFIX 行）
func ParseRuleSetText(body string) (cidrs []string, domains []string) {
	seenCIDR := make(map[string]struct{})
	seenDom := make(map[string]struct{})
	sc := bufio.NewScanner(strings.NewReader(body))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") || strings.HasPrefix(line, ";") {
			continue
		}
		if idx := strings.Index(line, "#"); idx > 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if idx := strings.Index(line, "//"); idx > 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		// 兼容 Clash / Surge 规则前缀: IP-CIDR,1.2.3.0/24,no-resolve / DOMAIN-SUFFIX,example.com
		if strings.Contains(line, ",") {
			parts := strings.Split(line, ",")
			if len(parts) >= 2 {
				kind := strings.ToUpper(strings.TrimSpace(parts[0]))
				val := strings.TrimSpace(parts[1])
				switch kind {
				case "IP-CIDR", "IP-CIDR6":
					line = val
				case "DOMAIN", "DOMAIN-SUFFIX":
					line = val
				default:
					continue
				}
			}
		}
		// 判断 CIDR 或纯 IP
		if _, err := netip.ParsePrefix(line); err == nil {
			if _, ok := seenCIDR[line]; !ok {
				seenCIDR[line] = struct{}{}
				cidrs = append(cidrs, line)
			}
			continue
		}
		if addr, err := netip.ParseAddr(line); err == nil {
			cidr := addr.String() + "/32"
			if addr.Is6() {
				cidr = addr.String() + "/128"
			}
			if _, ok := seenCIDR[cidr]; !ok {
				seenCIDR[cidr] = struct{}{}
				cidrs = append(cidrs, cidr)
			}
			continue
		}
		// 否则作为域名规则
		d := normalizeDomainRule(line)
		if d != "" && strings.Contains(d, ".") {
			if _, ok := seenDom[d]; !ok {
				seenDom[d] = struct{}{}
				domains = append(domains, d)
			}
		}
	}
	return cidrs, domains
}

func ruleSetCachePath(cacheDir, rawURL string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(rawURL)))
	return filepath.Join(cacheDir, "ruleset_"+hex.EncodeToString(sum[:8])+".txt")
}

// FetchRuleSetWithCache 拉取在线规则集并落盘缓存；网络失败时自动回退至本地缓存文件
func FetchRuleSetWithCache(ctx context.Context, rawURL, cacheDir string, timeout time.Duration) ([]string, []string, bool, error) {
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return nil, nil, false, fmt.Errorf("规则集 URL 为空")
	}
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: protectedDialer(timeout, nil).DialContext,
		},
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u, nil)
	if err == nil {
		resp, rErr := client.Do(req)
		if rErr == nil {
			data, readErr := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
			_ = resp.Body.Close()
			if readErr == nil && resp.StatusCode == http.StatusOK && len(data) > 0 {
				if cacheDir != "" {
					_ = os.MkdirAll(cacheDir, 0o755)
					_ = os.WriteFile(ruleSetCachePath(cacheDir, u), data, 0o644)
				}
				cidrs, doms := ParseRuleSetText(string(data))
				return cidrs, doms, false, nil
			}
			err = fmt.Errorf("HTTP %d: %v", resp.StatusCode, readErr)
		} else {
			err = rErr
		}
	}

	if cacheDir != "" {
		if cached, cErr := os.ReadFile(ruleSetCachePath(cacheDir, u)); cErr == nil && len(cached) > 0 {
			cidrs, doms := ParseRuleSetText(string(cached))
			return cidrs, doms, true, err
		}
	}
	return nil, nil, false, err
}

var (
	ruleSetSyncMu     sync.RWMutex
	ruleSetSyncStatus = make(map[string]RuleSetSyncEntry)
)

// SyncRuleSets 并发拉取/缓存多个规则集并更新状态快照
func SyncRuleSets(ctx context.Context, urls []string, cacheDir string) (allCIDRs []string, allDomains []string) {
	var outMu sync.Mutex
	var wg sync.WaitGroup
	for _, raw := range urls {
		u := strings.TrimSpace(raw)
		if u == "" {
			continue
		}
		wg.Add(1)
		go func(targetURL string) {
			defer wg.Done()
			cidrs, doms, fromCache, err := FetchRuleSetWithCache(ctx, targetURL, cacheDir, 8*time.Second)
			ent := RuleSetSyncEntry{
				URL:         targetURL,
				CIDRCount:   len(cidrs),
				DomainCount: len(doms),
				FromCache:   fromCache,
				LastSyncSec: time.Now().Unix(),
			}
			if err != nil {
				ent.LastError = err.Error()
			}
			ruleSetSyncMu.Lock()
			ruleSetSyncStatus[targetURL] = ent
			ruleSetSyncMu.Unlock()
			outMu.Lock()
			allCIDRs = append(allCIDRs, cidrs...)
			allDomains = append(allDomains, doms...)
			outMu.Unlock()
		}(u)
	}
	wg.Wait()
	return allCIDRs, allDomains
}

// GetRuleSetSyncStatusJSON 返回最近一次规则集热更新的状态 JSON
func GetRuleSetSyncStatusJSON() string {
	ruleSetSyncMu.RLock()
	defer ruleSetSyncMu.RUnlock()
	list := make([]RuleSetSyncEntry, 0, len(ruleSetSyncStatus))
	for _, v := range ruleSetSyncStatus {
		list = append(list, v)
	}
	b, _ := json.Marshal(list)
	return string(b)
}
