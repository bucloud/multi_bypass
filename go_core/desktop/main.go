package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"multi-vpn/core"
)

type startReq struct {
	NodeJSON      string   `json:"node_json"`
	WhitelistJSON string   `json:"whitelist_json"`
	ClientIP      string   `json:"client_ip"`
	ExcludedCIDRs []string `json:"excluded_cidrs"`
	ForceMode     int      `json:"force_mode"`
}

type desktopDaemon struct {
	mu      sync.Mutex
	cancel  context.CancelFunc
	engine  *core.Engine
	stats   *core.TrafficStats
	mgr     *core.TunnelManager
	tunWrap *desktopTUN
	state   string
	detail  string
}

func newDesktopDaemon() *desktopDaemon {
	return &desktopDaemon{state: "DISCONNECTED"}
}

func (d *desktopDaemon) setState(st, dt string) {
	d.mu.Lock()
	d.state = st
	d.detail = dt
	d.mu.Unlock()
}

func (d *desktopDaemon) stopLocked() {
	if d.cancel != nil {
		d.cancel()
		d.cancel = nil
	}
	if d.engine != nil {
		d.engine.Close()
		d.engine = nil
	}
	if d.tunWrap != nil {
		d.tunWrap.Close()
		d.tunWrap = nil
	}
	d.stats = nil
	d.mgr = nil
	d.state = "DISCONNECTED"
	d.detail = ""
}

func (d *desktopDaemon) Stop() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stopLocked()
}

func (d *desktopDaemon) Start(req startReq) error {
	d.Stop()

	var node core.NodeConfig
	if err := json.Unmarshal([]byte(req.NodeJSON), &node); err != nil {
		d.setState("ERROR", "节点 JSON 解析失败: "+err.Error())
		return err
	}
	var wl core.WhitelistConfig
	if err := json.Unmarshal([]byte(req.WhitelistJSON), &wl); err != nil {
		d.setState("ERROR", "白名单 JSON 解析失败: "+err.Error())
		return err
	}

	clientIP := strings.TrimSpace(req.ClientIP)
	if clientIP == "" {
		clientIP = strings.Split(node.ClientIP, "/")[0]
	}
	if clientIP == "" {
		clientIP = "10.172.96.2"
	}

	d.setState("CONNECTING", node.Name+" ("+node.ID+")")

	ctx, cancel := context.WithCancel(context.Background())
	newStats := core.NewTrafficStats()
	mgr := core.NewTunnelManager(node, newStats, core.ForceMode(req.ForceMode))

	mode, err := mgr.ConnectWithFallback(ctx)
	if err != nil {
		core.ApplyNodePenalty(node.ID, 30)
		cancel()
		d.setState("ERROR", err.Error())
		return err
	}
	core.ApplyNodePenalty(node.ID, -5)

	tuning := core.GetTuningConfig()
	clientV6 := ""
	if wl.EnableTunnelIPv6 {
		clientV6 = node.ClientIPv6
	}
	tunWrap, err := openDesktopTUN(clientIP, clientV6, tuning.MTU, node, req.ExcludedCIDRs)
	if err != nil {
		cancel()
		mgr.Close()
		d.setState("ERROR", "TUN 创建失败(请确认已授予管理员权限): "+err.Error())
		return err
	}

	eng, err := core.NewEngine(
		ctx,
		-1,
		mgr,
		wl,
		newStats,
		nil,
		tunWrap.WritePacket,
		func(st, dt string) { d.setState(st, dt) },
	)
	if err != nil {
		cancel()
		tunWrap.Close()
		d.setState("ERROR", err.Error())
		return err
	}

	d.mu.Lock()
	d.cancel = cancel
	d.engine = eng
	d.stats = newStats
	d.mgr = mgr
	d.tunWrap = tunWrap
	d.mu.Unlock()

	detail := node.Name + " (" + node.ID + ") -> " + mgr.ActiveEndpoint()
	switch mode {
	case core.ModeWireGuard:
		d.setState("CONNECTED_WG", detail)
	case core.ModePureProxy:
		d.setState("CONNECTED_PURE", detail)
	default:
		d.setState("CONNECTED_H2", detail)
	}

	go eng.Run()
	go tunWrap.ReadLoop(ctx, eng.InjectPacket)
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func main() {
	listenAddr := flag.String("listen", "127.0.0.1:17890", "Desktop IPC HTTP listen address")
	flag.Parse()

	d := newDesktopDaemon()
	mux := http.NewServeMux()

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":       true,
			"elevated": isElevated(),
			"pid":      os.Getpid(),
		})
	})

	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		st, dt := d.state, d.detail
		d.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]string{
			"state":  st,
			"detail": dt,
		})
	})

	mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		var req startReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := d.Start(req); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})

	mux.HandleFunc("/stop", func(w http.ResponseWriter, r *http.Request) {
		d.Stop()
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})

	mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		s := d.stats
		m := d.mgr
		d.mu.Unlock()
		if s == nil || m == nil {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("{}"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(s.SnapshotJSON(m.ActiveMode(), m.NodeID(), m.NodeName(), m.ActiveEndpoint(), m.ClientIP(), m.LastRttMs())))
	})

	mux.HandleFunc("/logs", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(core.DumpLogs()))
	})

	mux.HandleFunc("/auto_routes", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(core.GetAutoRouteStatusJSON()))
	})

	mux.HandleFunc("/reset_auto_routes", func(w http.ResponseWriter, r *http.Request) {
		core.ResetAutoRoutes()
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})

	mux.HandleFunc("/clear_logs", func(w http.ResponseWriter, r *http.Request) {
		core.ClearLogs()
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})

	mux.HandleFunc("/test_node", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			NodeJSON string `json:"node_json"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		ctx, c := context.WithTimeout(context.Background(), 12*time.Second)
		defer c()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(core.TestNodeConnectivityJSON(ctx, body.NodeJSON)))
	})

	mux.HandleFunc("/check_network_quality", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			NodeJSON string `json:"node_json"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		ctx, c := context.WithTimeout(context.Background(), 20*time.Second)
		defer c()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(core.RunNetworkQualityCheckJSON(ctx, body.NodeJSON)))
	})

	mux.HandleFunc("/rank_nodes", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			NodesJSON string `json:"nodes_json"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(core.RankNodesJSON(body.NodesJSON)))
	})

	mux.HandleFunc("/local_proxy/start", func(w http.ResponseWriter, r *http.Request) {
		var cfg core.LocalProxyConfig
		_ = json.NewDecoder(r.Body).Decode(&cfg)
		if err := core.StartLocalProxyWithConfig(cfg); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(core.GetLocalProxyStatusJSON()))
	})

	mux.HandleFunc("/local_proxy/stop", func(w http.ResponseWriter, r *http.Request) {
		core.StopLocalProxy()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(core.GetLocalProxyStatusJSON()))
	})

	mux.HandleFunc("/local_proxy/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(core.GetLocalProxyStatusJSON()))
	})

	mux.HandleFunc("/local_proxy/interfaces", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(core.GetLocalProxyInterfacesJSON()))
	})

	mux.HandleFunc("/local_proxy/conns", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(core.GetLocalProxyConnsJSON()))
	})

	mux.HandleFunc("/local_proxy/history", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(core.GetLocalProxyHistoryJSON()))
	})

	mux.HandleFunc("/local_proxy/rules", func(w http.ResponseWriter, r *http.Request) {
		var raw json.RawMessage
		_ = json.NewDecoder(r.Body).Decode(&raw)
		if err := core.UpdateLocalProxyRulesJSON(string(raw)); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	mux.HandleFunc("/reset_penalties", func(w http.ResponseWriter, r *http.Request) {
		core.ResetNodePenalties()
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})

	mux.HandleFunc("/network_info", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(core.GetDeviceNetworkInfoJSON()))
	})

	mux.HandleFunc("/tuning", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			CfgJSON string `json:"cfg_json"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if err := core.SetTuningConfigJSON(body.CfgJSON); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"ok": "true"})
	})

	mux.HandleFunc("/share/encrypt", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			APIURL     string `json:"api_url"`
			Token      string `json:"token"`
			TTLSeconds int64  `json:"ttl_seconds"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(core.EncryptShareConfigJSON(body.APIURL, body.Token, body.TTLSeconds)))
	})

	mux.HandleFunc("/share/decrypt", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Cipher string `json:"cipher"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(core.DecryptShareConfigJSON(body.Cipher)))
	})

	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		d.Stop()
		_ = srv.Close()
	}()

	log.Printf("multivpn-core desktop daemon listening on %s", *listenAddr)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "daemon error: %v\n", err)
		os.Exit(1)
	}
}
