package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

var (
	dnsCacheMu sync.RWMutex
	dnsCache   = make(map[string]dnsCacheEntry)
)

type dnsCacheEntry struct {
	ips []string
	exp time.Time
}

// SmartDialContext 解决 Android/iOS gomobile DNS 依赖 /etc/resolv.conf 失败，并使用 Happy Eyeballs 并发竞速拨号
func SmartDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	timeout := time.Duration(GetTuningConfig().DialTimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return (&net.Dialer{Timeout: timeout}).DialContext(ctx, network, addr)
	}
	if net.ParseIP(host) != nil {
		return (&net.Dialer{Timeout: timeout}).DialContext(ctx, network, addr)
	}

	ips, err := resolveHostMulti(ctx, host)
	if err != nil || len(ips) == 0 {
		return (&net.Dialer{Timeout: timeout}).DialContext(ctx, network, addr)
	}

	if len(ips) == 1 {
		return (&net.Dialer{Timeout: timeout}).DialContext(ctx, network, net.JoinHostPort(ips[0], port))
	}

	// Happy Eyeballs 并发竞速：避免不可达的 IPv6/IPv4 串行超时拖死握手
	raceCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	type dialRes struct {
		conn net.Conn
		err  error
	}
	ch := make(chan dialRes, len(ips))
	for _, ip := range ips {
		go func(targetIP string) {
			d := &net.Dialer{Timeout: timeout}
			c, dErr := d.DialContext(raceCtx, network, net.JoinHostPort(targetIP, port))
			select {
			case ch <- dialRes{conn: c, err: dErr}:
			default:
				if c != nil {
					_ = c.Close()
				}
			}
		}(ip)
	}

	var lastErr error
	for range ips {
		select {
		case <-raceCtx.Done():
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, raceCtx.Err()
		case r := <-ch:
			if r.err == nil && r.conn != nil {
				cancel()
				return r.conn, nil
			}
			if r.err != nil {
				lastErr = r.err
			}
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("无法连接 %s", addr)
}

func resolveHostMulti(ctx context.Context, host string) ([]string, error) {
	dnsCacheMu.RLock()
	if ent, ok := dnsCache[host]; ok && time.Now().Before(ent.exp) && len(ent.ips) > 0 {
		dnsCacheMu.RUnlock()
		return ent.ips, nil
	}
	dnsCacheMu.RUnlock()

	sysCtx, c1 := context.WithTimeout(ctx, 1500*time.Millisecond)
	ips, err := net.DefaultResolver.LookupHost(sysCtx, host)
	c1()
	if err == nil && len(ips) > 0 {
		cacheDNS(host, ips)
		return ips, nil
	}

	for _, dnsServer := range []string{"1.1.1.1:53", "8.8.8.8:53"} {
		r := &net.Resolver{
			PreferGo: true,
			Dial: func(dCtx context.Context, network, address string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 1500 * time.Millisecond}).DialContext(dCtx, "udp", dnsServer)
			},
		}
		qCtx, c2 := context.WithTimeout(ctx, 2*time.Second)
		ips, err = r.LookupHost(qCtx, host)
		c2()
		if err == nil && len(ips) > 0 {
			Logf("[dns] 通过 %s 解析 %s -> %v", dnsServer, host, ips)
			cacheDNS(host, ips)
			return ips, nil
		}
	}

	if dohIPs, dohErr := lookupDoH(ctx, host); dohErr == nil && len(dohIPs) > 0 {
		Logf("[dns] 通过 DoH 解析 %s -> %v", host, dohIPs)
		cacheDNS(host, dohIPs)
		return dohIPs, nil
	}

	if err != nil {
		return nil, err
	}
	return nil, errors.New("DNS 解析无结果")
}

func cacheDNS(host string, ips []string) {
	dnsCacheMu.Lock()
	dnsCache[host] = dnsCacheEntry{ips: ips, exp: time.Now().Add(2 * time.Minute)}
	dnsCacheMu.Unlock()
}

func lookupDoH(ctx context.Context, host string) ([]string, error) {
	dCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()

	req, err := http.NewRequestWithContext(dCtx, http.MethodGet, "https://1.1.1.1/dns-query?name="+host+"&type=A", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-json")
	client := &http.Client{Timeout: 2500 * time.Millisecond}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var body struct {
		Answer []struct {
			Type int    `json:"type"`
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, err
	}
	var out []string
	for _, a := range body.Answer {
		if a.Type == 1 && net.ParseIP(strings.TrimSpace(a.Data)) != nil {
			out = append(out, strings.TrimSpace(a.Data))
		}
	}
	if len(out) == 0 {
		return nil, errors.New("DoH 无 A 记录")
	}
	return out, nil
}
