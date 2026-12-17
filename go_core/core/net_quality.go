package core

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// NetworkQualityReport 多方位网络质量检测结果与参数调整建议
type NetworkQualityReport struct {
	NodeID       string           `json:"node_id"`
	Target       string           `json:"target"`
	ProbeMethod  string           `json:"probe_method"`
	Sent         int              `json:"sent"`
	Received     int              `json:"received"`
	LossPct      float64          `json:"loss_pct"`
	MinRTTMs     int64            `json:"min_rtt_ms"`
	AvgRTTMs     int64            `json:"avg_rtt_ms"`
	MaxRTTMs     int64            `json:"max_rtt_ms"`
	JitterMs     int64            `json:"jitter_ms"`
	DownloadMbps float64          `json:"download_mbps"`
	DownloadMB   float64          `json:"download_mb"`
	Grade        string           `json:"grade"`
	Recommended  CoreTuningConfig `json:"recommended"`
	RecForceMode int              `json:"rec_force_mode"` // 0=Auto 1=WG 2=WG-over-WSS 3=Pure
	Tips         []string         `json:"tips"`
}

// RunNetworkQualityCheck 对指定节点执行多轮延迟/抖动/丢包率探测与限时下载测速，并生成参数调整建议
func RunNetworkQualityCheck(ctx context.Context, node NodeConfig) NetworkQualityReport {
	rep := NetworkQualityReport{
		NodeID:      node.ID,
		MinRTTMs:    -1,
		AvgRTTMs:    -1,
		MaxRTTMs:    -1,
		Recommended: DefaultTuningConfig(),
	}

	const rounds = 6
	rep.Sent = rounds
	var rtts []int64

	// 1. 优先对解析去重后的 WG 端点进行握手/UDP 多轮探测
	eps := ResolveAndDedupeWGEndpoints(ctx, node.WGEndpoints)
	if len(eps) > 0 {
		allowV6 := HasIPv6Connectivity()
		var targetEP string
		for _, ep := range eps {
			if !allowV6 {
				if h, _, err := net.SplitHostPort(ep); err == nil {
					if ip := net.ParseIP(h); ip != nil && ip.To4() == nil {
						continue
					}
				}
			}
			targetEP = ep
			break
		}
		if targetEP == "" {
			targetEP = eps[0]
		}
		rep.Target = targetEP
		hasKeys := node.ClientPrivKey != "" && node.WGPublicKey != ""
		if hasKeys {
			rep.ProbeMethod = "WG-Handshake"
		} else {
			rep.ProbeMethod = "UDP"
		}

		for i := 0; i < rounds; i++ {
			select {
			case <-ctx.Done():
				break
			default:
			}
			pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			if hasKeys {
				rtt, err := ProbeWGHandshake(pCtx, node.ClientPrivKey, node.WGPublicKey, targetEP)
				if err == nil && rtt >= 0 {
					rtts = append(rtts, rtt)
				}
			} else {
				t0 := time.Now()
				conn, err := protectedDialer(2*time.Second, nil).DialContext(pCtx, "udp", targetEP)
				if err == nil {
					_ = conn.Close()
					rtts = append(rtts, time.Since(t0).Milliseconds())
				}
			}
			cancel()
			if i < rounds-1 {
				time.Sleep(120 * time.Millisecond)
			}
		}
	}

	// 2. 若无 WG 端点或 WG 全部丢包，回退到 H2Fallback 的 TCP+TLS 握手多轮探测
	if len(rtts) == 0 && strings.TrimSpace(node.H2Fallback) != "" {
		u, err := url.Parse(strings.TrimSpace(node.H2Fallback))
		if err == nil && u.Hostname() != "" {
			port := u.Port()
			if port == "" {
				if u.Scheme == "http" {
					port = "80"
				} else {
					port = "443"
				}
			}
			addr := net.JoinHostPort(u.Hostname(), port)
			rep.Target = addr
			rep.ProbeMethod = "TCP+TLS"
			tlsCfg := buildFallbackTLSConfig(u, node.H2Insecure)
			tlsCfg.ServerName = u.Hostname()

			for i := 0; i < rounds; i++ {
				select {
				case <-ctx.Done():
					break
				default:
				}
				pCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
				t0 := time.Now()
				conn, dErr := SmartDialContext(pCtx, "tcp", addr)
				if dErr == nil {
					if u.Scheme != "http" {
						tc := tls.Client(conn, tlsCfg.Clone())
						if hErr := tc.HandshakeContext(pCtx); hErr == nil {
							rtts = append(rtts, time.Since(t0).Milliseconds())
						}
						_ = tc.Close()
					} else {
						rtts = append(rtts, time.Since(t0).Milliseconds())
						_ = conn.Close()
					}
				}
				cancel()
				if i < rounds-1 {
					time.Sleep(120 * time.Millisecond)
				}
			}
		}
	}

	rep.Received = len(rtts)
	if rep.Sent > 0 {
		rep.LossPct = math.Round(float64(rep.Sent-rep.Received)/float64(rep.Sent)*1000) / 10
	}
	if len(rtts) > 0 {
		var sum int64
		rep.MinRTTMs = rtts[0]
		rep.MaxRTTMs = rtts[0]
		for i, r := range rtts {
			sum += r
			if r < rep.MinRTTMs {
				rep.MinRTTMs = r
			}
			if r > rep.MaxRTTMs {
				rep.MaxRTTMs = r
			}
			if i > 0 {
				diff := r - rtts[i-1]
				if diff < 0 {
					diff = -diff
				}
				rep.JitterMs += diff
			}
		}
		rep.AvgRTTMs = sum / int64(len(rtts))
		if len(rtts) > 1 {
			rep.JitterMs = rep.JitterMs / int64(len(rtts)-1)
		}
	}

	// 3. 限时下载速率测速（最多 4s，避免阻塞 UI 过久）
	dlBytes, dlMbps := probeDownloadSpeed(ctx)
	rep.DownloadMB = math.Round(float64(dlBytes)/(1024*1024)*100) / 100
	rep.DownloadMbps = math.Round(dlMbps*100) / 100

	// 4. 分级与参数调优建议
	applyQualityRecommendations(&rep)
	return rep
}

func probeDownloadSpeed(ctx context.Context) (int64, float64) {
	urls := []string{
		"https://speed.cloudflare.com/__down?bytes=5000000",
		"https://proof.ovh.net/files/1Mb.dat",
	}
	client := &http.Client{
		Timeout: 4500 * time.Millisecond,
		Transport: &http.Transport{
			DialContext: func(dCtx context.Context, network, addr string) (net.Conn, error) {
				return SmartDialContext(dCtx, network, addr)
			},
			DisableCompression: true,
		},
	}

	for _, u := range urls {
		dCtx, cancel := context.WithTimeout(ctx, 4200*time.Millisecond)
		req, err := http.NewRequestWithContext(dCtx, http.MethodGet, u, nil)
		if err != nil {
			cancel()
			continue
		}
		t0 := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			continue
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			cancel()
			continue
		}
		n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, 8*1024*1024))
		_ = resp.Body.Close()
		cancel()
		elapsed := time.Since(t0).Seconds()
		if n > 32*1024 && elapsed > 0.05 {
			mbps := (float64(n) * 8.0) / elapsed / 1_000_000.0
			return n, mbps
		}
	}
	return 0, 0
}

func applyQualityRecommendations(rep *NetworkQualityReport) {
	rec := GetTuningConfig()
	rec.WeakNetBoost = false
	rep.RecForceMode = 0
	tips := make([]string, 0, 4)

	switch {
	case rep.Received == 0 || rep.LossPct >= 15:
		rep.Grade = "SEVERE"
		rec.MTU = 1280
		rec.WGKeepaliveSec = 10
		rec.WSSConns = 12
		rec.TxQueueSize = 8192
		rec.WSBufferKB = 128
		rec.DialTimeoutSec = 10
		rec.WeakNetBoost = true
		rep.RecForceMode = 2
		tips = append(tips,
			fmt.Sprintf("丢包严重 (%.1f%%)，建议开启弱网增强，优先使用 QUIC/H3 (0-RTT) 或高并发 WG-over-WSS。", rep.LossPct),
			"建议将 MTU 下调至 1280，减少分片重传概率；Keepalive 缩短至 10s。",
			"建议将 WSS 并发提升至 12 条，降低单条 TCP 丢包导致的队头阻塞。",
		)
	case rep.LossPct >= 5 || rep.JitterMs >= 40 || rep.AvgRTTMs >= 250:
		rep.Grade = "POOR"
		rec.MTU = 1280
		rec.WGKeepaliveSec = 15
		rec.WSSConns = 8
		rec.TxQueueSize = 4096
		rec.WSBufferKB = 128
		rec.DialTimeoutSec = 8
		rec.WeakNetBoost = true
		rep.RecForceMode = 0
		tips = append(tips,
			fmt.Sprintf("弱网特征明显（丢包 %.1f%% / 抖动 %dms / RTT %dms），建议开启弱网增强。", rep.LossPct, rep.JitterMs, rep.AvgRTTMs),
			"建议将 MTU 设为 1280、Keepalive 设为 15s、WSS 并发调至 8 条。",
		)
	case rep.LossPct > 0 || rep.AvgRTTMs >= 150:
		rep.Grade = "FAIR"
		rec.MTU = 1360
		rec.WGKeepaliveSec = 20
		rec.WSSConns = 6
		rec.TxQueueSize = 4096
		rec.WSBufferKB = 128
		rec.DialTimeoutSec = 6
		tips = append(tips,
			"链路质量一般，保持当前默认并发 (6 条) 与自动优选模式即可。",
			"若偶发卡顿，可手动开启「弱网增强」让探测优先选择 HTTP/3 (QUIC)。",
		)
	default:
		if rep.AvgRTTMs < 80 {
			rep.Grade = "EXCELLENT"
		} else {
			rep.Grade = "GOOD"
		}
		rec.MTU = 1400
		rec.WGKeepaliveSec = 25
		rec.WSSConns = 4
		rec.TxQueueSize = 4096
		rec.WSBufferKB = 256
		rec.DialTimeoutSec = 6
		tips = append(tips,
			"链路稳定低丢包，可适度增大 MTU (1400) 与 WS 缓冲 (256KB) 提升吞吐。",
			"无需高并发冗余，WSS 并发保持 4 条即可节省电量与连接开销。",
		)
	}

	if rep.DownloadMbps > 0 && rep.DownloadMbps < 5 {
		tips = append(tips, fmt.Sprintf("当前下载速率偏低 (%.2f Mbps)，建议优先选择更近节点或 H3 纯代理。", rep.DownloadMbps))
	} else if rep.DownloadMbps >= 50 {
		tips = append(tips, fmt.Sprintf("下载带宽充足 (%.2f Mbps)，推荐保持自动优选以兼顾最低延迟。", rep.DownloadMbps))
	}

	rep.Recommended = rec.normalized()
	rep.Tips = tips
}

func RunNetworkQualityCheckJSON(ctx context.Context, nodeJSON string) string {
	var node NodeConfig
	if err := json.Unmarshal([]byte(nodeJSON), &node); err != nil {
		b, _ := json.Marshal(NetworkQualityReport{Grade: "SEVERE", Tips: []string{err.Error()}})
		return string(b)
	}
	b, _ := json.Marshal(RunNetworkQualityCheck(ctx, node))
	return string(b)
}
