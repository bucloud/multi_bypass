package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/curve25519"
)

type PeerRecord struct {
	Slot          int    `json:"slot"`
	DeviceID      string `json:"device_id"`
	PrivateKey    string `json:"client_privkey"`
	PublicKey     string `json:"pubkey"`
	ClientIP      string `json:"client_ip"`
	ClientIPv6    string `json:"client_ipv6"`
	Endpoint      string `json:"endpoint,omitempty"`
	RxBytes       uint64 `json:"rx_bytes"`
	TxBytes       uint64 `json:"tx_bytes"`
	LastHandshake int64  `json:"last_handshake"`
	UpdatedAt     int64  `json:"updated_at"`
}

type WGManager struct {
	mu       sync.Mutex
	iface    string
	subnet4  string
	subnet6  string
	dataFile string
	srcDir   string
	peers    map[string]*PeerRecord
	adminTok string
}

func NewWGManager(iface, subnet4Prefix, subnet6Prefix, dataDir, srcDir, adminToken string) *WGManager {
	_ = os.MkdirAll(dataDir, 0700)
	m := &WGManager{
		iface:    iface,
		subnet4:  strings.TrimSuffix(subnet4Prefix, "."),
		subnet6:  strings.TrimSuffix(subnet6Prefix, ":"),
		dataFile: filepath.Join(dataDir, "peers.json"),
		srcDir:   srcDir,
		peers:    make(map[string]*PeerRecord),
		adminTok: adminToken,
	}
	m.loadPeers()
	m.syncAllToKernel()
	return m
}

func (m *WGManager) loadPeers() {
	raw, err := os.ReadFile(m.dataFile)
	if err != nil {
		return
	}
	var list []*PeerRecord
	if json.Unmarshal(raw, &list) == nil {
		for _, p := range list {
			if p.DeviceID != "" && p.PublicKey != "" {
				m.peers[p.DeviceID] = p
			}
		}
	}
}

func (m *WGManager) savePeersLocked() {
	list := make([]*PeerRecord, 0, len(m.peers))
	for _, p := range m.peers {
		list = append(list, p)
	}
	b, _ := json.MarshalIndent(list, "", "  ")
	_ = os.WriteFile(m.dataFile, b, 0600)
}

func (m *WGManager) syncAllToKernel() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, p := range m.peers {
		_ = m.applyPeerToWG(p)
	}
}

func (m *WGManager) applyPeerToWG(p *PeerRecord) error {
	allowed := strings.Split(p.ClientIP, "/")[0] + "/32"
	if v6 := strings.TrimSpace(strings.Split(p.ClientIPv6, "/")[0]); v6 != "" {
		allowed += "," + v6 + "/128"
	}
	cmd := exec.Command("wg", "set", m.iface, "peer", p.PublicKey, "allowed-ips", allowed)
	return cmd.Run()
}

func (m *WGManager) removePeerFromWG(pubKey string) error {
	return exec.Command("wg", "set", m.iface, "peer", pubKey, "remove").Run()
}

func generateWGKeyPair() (privB64, pubB64 string, err error) {
	var priv [32]byte
	if _, err = rand.Read(priv[:]); err != nil {
		return "", "", err
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv[:]), base64.StdEncoding.EncodeToString(pub), nil
}

type wgLivePeer struct {
	Endpoint      string
	LastHandshake int64
	RxBytes       uint64
	TxBytes       uint64
}

func (m *WGManager) readLiveWG() (pubKey string, listenPort int, live map[string]wgLivePeer, totalRx, totalTx uint64) {
	live = make(map[string]wgLivePeer)
	out, err := exec.Command("wg", "show", m.iface, "dump").Output()
	if err != nil {
		return "", 0, live, 0, 0
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	for i, line := range lines {
		cols := strings.Split(line, "\t")
		if i == 0 && len(cols) >= 3 {
			pubKey = cols[1]
			listenPort, _ = strconv.Atoi(cols[2])
			continue
		}
		if len(cols) >= 8 {
			pk := cols[0]
			ep := cols[2]
			if ep == "(none)" {
				ep = ""
			}
			hs, _ := strconv.ParseInt(cols[4], 10, 64)
			rx, _ := strconv.ParseUint(cols[5], 10, 64)
			tx, _ := strconv.ParseUint(cols[6], 10, 64)
			live[pk] = wgLivePeer{
				Endpoint:      ep,
				LastHandshake: hs,
				RxBytes:       rx,
				TxBytes:       tx,
			}
			totalRx += rx
			totalTx += tx
		}
	}
	return pubKey, listenPort, live, totalRx, totalTx
}

func (m *WGManager) adminAuthOK(r *http.Request) bool {
	if m.adminTok == "" {
		return false
	}
	v := strings.TrimSpace(r.Header.Get("Authorization"))
	v = strings.TrimPrefix(v, "Bearer ")
	return subtle.ConstantTimeCompare([]byte(v), []byte(m.adminTok)) == 1
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (m *WGManager) HandleAdmin(w http.ResponseWriter, r *http.Request) {
	if !m.adminAuthOK(r) {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	switch r.URL.Path {
	case "/admin/status":
		if r.Method != http.MethodGet {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		pubKey, port, live, totalRx, totalTx := m.readLiveWG()
		m.mu.Lock()
		peersOut := make([]PeerRecord, 0, len(m.peers))
		for _, p := range m.peers {
			cp := *p
			cp.PrivateKey = ""
			if st, ok := live[p.PublicKey]; ok {
				cp.Endpoint = st.Endpoint
				cp.LastHandshake = st.LastHandshake
				cp.RxBytes = st.RxBytes
				cp.TxBytes = st.TxBytes
			}
			peersOut = append(peersOut, cp)
		}
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"wg_iface":       m.iface,
			"wg_pubkey":      pubKey,
			"wg_port":        port,
			"total_rx_bytes": totalRx,
			"total_tx_bytes": totalTx,
			"active_peers":   len(peersOut),
			"peers":          peersOut,
		})

	case "/admin/lease":
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			DeviceID string `json:"device_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.DeviceID) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing device_id"})
			return
		}
		devID := strings.TrimSpace(req.DeviceID)
		srvPub, _, _, _, _ := m.readLiveWG()

		m.mu.Lock()
		defer m.mu.Unlock()

		if p, ok := m.peers[devID]; ok && p.PrivateKey != "" && p.ClientIP != "" {
			p.UpdatedAt = time.Now().Unix()
			_ = m.applyPeerToWG(p)
			m.savePeersLocked()
			writeJSON(w, http.StatusOK, map[string]any{
				"slot":           p.Slot,
				"client_ip":      p.ClientIP,
				"client_ipv6":    p.ClientIPv6,
				"client_privkey": p.PrivateKey,
				"wg_pubkey":      srvPub,
			})
			return
		}

		usedSlots := make(map[int]bool)
		if out, kErr := exec.Command("wg", "show", m.iface, "allowed-ips").Output(); kErr == nil {
			for _, line := range strings.Split(string(out), "\n") {
				fields := strings.Fields(line)
				if len(fields) < 2 {
					continue
				}
				for _, f := range fields[1:] {
					if strings.HasPrefix(f, m.subnet4+".") {
						ipPart := strings.Split(strings.TrimPrefix(f, m.subnet4+"."), "/")[0]
						if hostNum, pErr := strconv.Atoi(ipPart); pErr == nil && hostNum >= 2 && hostNum <= 254 {
							usedSlots[hostNum-2] = true
						}
					}
				}
			}
		}
		var oldest *PeerRecord
		for _, p := range m.peers {
			usedSlots[p.Slot] = true
			if oldest == nil || p.UpdatedAt < oldest.UpdatedAt {
				oldest = p
			}
		}

		slot := -1
		for s := 0; s <= 252; s++ {
			if !usedSlots[s] {
				slot = s
				break
			}
		}
		if slot < 0 && oldest != nil {
			slot = oldest.Slot
			_ = m.removePeerFromWG(oldest.PublicKey)
			delete(m.peers, oldest.DeviceID)
		}
		if slot < 0 {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "no free peer slots"})
			return
		}

		priv, pub, err := generateWGKeyPair()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		hostNum := slot + 2
		rec := &PeerRecord{
			Slot:       slot,
			DeviceID:   devID,
			PrivateKey: priv,
			PublicKey:  pub,
			ClientIP:   fmt.Sprintf("%s.%d/24", m.subnet4, hostNum),
			ClientIPv6: func() string { if m.subnet6 != "" { return fmt.Sprintf("%s::%d/64", m.subnet6, hostNum) }; return "" }(),
			UpdatedAt:  time.Now().Unix(),
		}
		if err := m.applyPeerToWG(rec); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "wg set failed: " + err.Error()})
			return
		}
		m.peers[devID] = rec
		m.savePeersLocked()

		writeJSON(w, http.StatusOK, map[string]any{
			"slot":           rec.Slot,
			"client_ip":      rec.ClientIP,
			"client_ipv6":    rec.ClientIPv6,
			"client_privkey": rec.PrivateKey,
			"wg_pubkey":      srvPub,
		})

	case "/admin/peer":
		if r.Method != http.MethodDelete {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		devID := strings.TrimSpace(r.URL.Query().Get("device_id"))
		m.mu.Lock()
		defer m.mu.Unlock()
		if p, ok := m.peers[devID]; ok {
			_ = m.removePeerFromWG(p.PublicKey)
			delete(m.peers, devID)
			m.savePeersLocked()
			writeJSON(w, http.StatusOK, map[string]any{"removed": devID})
			return
		}
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "peer not found"})

	case "/admin/update":
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			TarURL string `json:"tar_url"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "updating"})
		go func() {
			time.Sleep(300 * time.Millisecond)
			_ = SelfUpdate(m.srcDir, req.TarURL)
		}()

	default:
		http.NotFound(w, r)
	}
}

// SelfUpdate 支持从 mini 源码包 URL 下载解压编译，或从本地 mini 源码目录直接编译替换
func SelfUpdate(srcDir, tarURL string) error {
	if srcDir == "" {
		srcDir = "/usr/local/src/wg-wss-proxy"
	}
	if tarURL != "" {
		tmpDir, err := os.MkdirTemp("", "wg-wss-update-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmpDir)
		tgz := filepath.Join(tmpDir, "mini.tar.gz")
		if out, err := exec.Command("curl", "-fsSL", tarURL, "-o", tgz).CombinedOutput(); err != nil {
			return fmt.Errorf("download mini pkg failed: %v (%s)", err, string(out))
		}
		if out, err := exec.Command("tar", "-xzf", tgz, "-C", tmpDir).CombinedOutput(); err != nil {
			return fmt.Errorf("extract mini pkg failed: %v (%s)", err, string(out))
		}
		extracted := filepath.Join(tmpDir, "wg-wss-proxy")
		if _, err := os.Stat(filepath.Join(extracted, "go.mod")); err == nil {
			_ = os.RemoveAll(srcDir)
			_ = os.MkdirAll(filepath.Dir(srcDir), 0755)
			_ = exec.Command("cp", "-a", extracted, srcDir).Run()
		}
	}

	if _, err := os.Stat(filepath.Join(srcDir, "go.mod")); err != nil {
		return fmt.Errorf("mini source not found in %s (pass -tar-url or extract mini package)", srcDir)
	}

	binPath, _ := os.Executable()
	if binPath == "" {
		binPath = "/usr/local/bin/wg-wss-proxy"
	}
	tmpBin := binPath + ".new"
	buildCmd := exec.Command("go", "build", "-ldflags=-s -w", "-o", tmpBin, ".")
	buildCmd.Dir = srcDir
	if out, err := buildCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("go build failed: %v (%s)", err, string(out))
	}
	if err := os.Rename(tmpBin, binPath); err != nil {
		return err
	}
	os.Exit(0)
	return nil
}
