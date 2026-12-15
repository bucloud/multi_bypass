package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

func parseCSVList(raw string) []string {
	seen := make(map[string]struct{})
	var out []string
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == ';'
	})
	for _, f := range fields {
		d := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(f, ".")))
		if d == "" {
			continue
		}
		if _, ok := seen[d]; ok {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	return out
}

type cfDNSBinding struct {
	zone string
	fqdn string
}

func resolveDomainsAndBindings(domainsRaw, zonesRaw, singleName string) ([]string, []cfDNSBinding) {
	zones := parseCSVList(zonesRaw)
	name := strings.ToLower(strings.TrimSpace(strings.Trim(singleName, ".")))
	var domains []string
	var bindings []cfDNSBinding
	seen := make(map[string]struct{})

	addDomain := func(d string) {
		d = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(d, ".")))
		if d == "" {
			return
		}
		if _, ok := seen[d]; ok {
			return
		}
		seen[d] = struct{}{}
		domains = append(domains, d)
	}

	if len(zones) > 0 && name != "" {
		for _, z := range zones {
			fqdn := z
			if name != "@" {
				fqdn = name + "." + z
			}
			addDomain(fqdn)
			bindings = append(bindings, cfDNSBinding{zone: z, fqdn: fqdn})
		}
	}
	for _, d := range parseCSVList(domainsRaw) {
		addDomain(d)
	}
	return domains, bindings
}

func buildTLSConfig(ctx context.Context, domainsRaw, zonesRaw, singleName, manualIPv4, manualIPv6, certFile, keyFile, cacheDir, cfToken string) (*tls.Config, http.Handler, error) {
	domains, bindings := resolveDomainsAndBindings(domainsRaw, zonesRaw, singleName)

	// 1. 静态证书文件模式（支持后台热更新检测）
	if certFile != "" && keyFile != "" {
		cert, err := loadKeyPairWithLeaf(certFile, keyFile)
		if err != nil {
			return nil, nil, err
		}
		var ptr atomic.Pointer[tls.Certificate]
		ptr.Store(cert)
		go watchStaticCertFiles(ctx, certFile, keyFile, &ptr)
		return &tls.Config{
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"h3", "h2", "http/1.1"},
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				if c := ptr.Load(); c != nil {
					return c, nil
				}
				return nil, errors.New("no TLS certificate loaded")
			},
		}, nil, nil
	}

	if len(domains) == 0 {
		return nil, nil, errors.New("must specify -domain or (-cf-zones and -cf-name)")
	}

	// 2. Cloudflare 自动注册 DNS + DNS-01 多域名证书签发与 goroutine 热更新模式
	cfToken = strings.TrimSpace(cfToken)
	if cfToken != "" {
		mgr, err := newCFCertManager(domains, bindings, manualIPv4, manualIPv6, cacheDir, cfToken)
		if err != nil {
			return nil, nil, err
		}
		if err := mgr.ensureInitial(ctx); err != nil {
			return nil, nil, err
		}
		go mgr.runLoop(ctx)
		return &tls.Config{
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"h3", "h2", "http/1.1"},
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				if c := mgr.current.Load(); c != nil {
					return c, nil
				}
				return nil, errors.New("no TLS certificate available")
			},
		}, nil, nil
	}

	// 3. 默认 HTTP-01 autocert 模式（支持多域名白名单）
	m := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		HostPolicy: autocert.HostWhitelist(domains...),
		Cache:      autocert.DirCache(cacheDir),
	}
	tlsCfg := m.TLSConfig()
	tlsCfg.MinVersion = tls.VersionTLS12
	tlsCfg.NextProtos = []string{"h3", "h2", "http/1.1", "acme-tls/1"}
	return tlsCfg, m.HTTPHandler(nil), nil
}

func loadKeyPairWithLeaf(certFile, keyFile string) (*tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	if len(cert.Certificate) > 0 {
		cert.Leaf, _ = x509.ParseCertificate(cert.Certificate[0])
	}
	return &cert, nil
}

func watchStaticCertFiles(ctx context.Context, certFile, keyFile string, ptr *atomic.Pointer[tls.Certificate]) {
	var lastCertMod, lastKeyMod time.Time
	if st, err := os.Stat(certFile); err == nil {
		lastCertMod = st.ModTime()
	}
	if st, err := os.Stat(keyFile); err == nil {
		lastKeyMod = st.ModTime()
	}
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			stC, errC := os.Stat(certFile)
			stK, errK := os.Stat(keyFile)
			if errC != nil || errK != nil {
				continue
			}
			if stC.ModTime().After(lastCertMod) || stK.ModTime().After(lastKeyMod) {
				if c, err := loadKeyPairWithLeaf(certFile, keyFile); err == nil {
					ptr.Store(c)
					lastCertMod = stC.ModTime()
					lastKeyMod = stK.ModTime()
					log.Printf("[tls] 检测到静态证书文件更新，已热重载 (%s)", certFile)
				} else {
					log.Printf("[tls] 静态证书热重载失败: %v", err)
				}
			}
		}
	}
}

type cfCertManager struct {
	domains    []string
	bindings   []cfDNSBinding
	manualIPv4 string
	manualIPv6 string
	cacheDir   string
	cfToken    string
	certPath   string
	keyPath    string
	acctPath   string
	current    atomic.Pointer[tls.Certificate]
	httpCli    *http.Client
}

func newCFCertManager(domains []string, bindings []cfDNSBinding, manualIPv4, manualIPv6, cacheDir, cfToken string) (*cfCertManager, error) {
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return nil, err
	}
	return &cfCertManager{
		domains:    domains,
		bindings:   bindings,
		manualIPv4: strings.TrimSpace(manualIPv4),
		manualIPv6: strings.TrimSpace(manualIPv6),
		cacheDir:   cacheDir,
		cfToken:    cfToken,
		certPath: filepath.Join(cacheDir, "cf-live-cert.pem"),
		keyPath:  filepath.Join(cacheDir, "cf-live-key.pem"),
		acctPath: filepath.Join(cacheDir, "cf-acme-account.pem"),
		httpCli:  &http.Client{Timeout: 20 * time.Second},
	}, nil
}

func (m *cfCertManager) ensureInitial(ctx context.Context) error {
	// 先自动注册/更新 Cloudflare A/AAAA DNS 记录
	if len(m.bindings) > 0 {
		dnsCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		if err := m.syncDNSRecords(dnsCtx); err != nil {
			log.Printf("[dns-cf] 启动同步 DNS 记录警告: %v", err)
		}
		cancel()
	}

	if c, err := loadKeyPairWithLeaf(m.certPath, m.keyPath); err == nil {
		m.current.Store(c)
		if !m.needsRenewal(c) {
			log.Printf("[tls-cf] 已加载缓存证书 (域名=%v, 过期时间=%s)", m.domains, c.Leaf.NotAfter.Format(time.RFC3339))
			return nil
		}
		if c.Leaf != nil && time.Now().Before(c.Leaf.NotAfter) {
			log.Printf("[tls-cf] 缓存证书即将过期或域名变更，先使用缓存启动并在后台续签 (域名=%v)", m.domains)
			go func() {
				rCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
				defer cancel()
				if err := m.renewAndSwap(rCtx); err != nil {
					log.Printf("[tls-cf] 后台初始续签失败: %v", err)
				}
			}()
			return nil
		}
	}

	log.Printf("[tls-cf] 正在通过 Cloudflare DNS-01 申请证书 (域名=%v)...", m.domains)
	initCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	return m.renewAndSwap(initCtx)
}

func (m *cfCertManager) runLoop(ctx context.Context) {
	wait := 1 * time.Hour
	for {
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}

		if len(m.bindings) > 0 {
			dnsCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			if err := m.syncDNSRecords(dnsCtx); err != nil {
				log.Printf("[dns-cf] 后台巡检同步 DNS 记录失败: %v", err)
			}
			cancel()
		}

		c := m.current.Load()
		if !m.needsRenewal(c) {
			wait = 1 * time.Hour
			continue
		}
		log.Printf("[tls-cf] 证书满足续签条件，开始通过 Cloudflare DNS-01 后台续签...")
		rCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		err := m.renewAndSwap(rCtx)
		cancel()
		if err != nil {
			log.Printf("[tls-cf] 后台续签失败，10 分钟后重试: %v", err)
			wait = 10 * time.Minute
		} else {
			wait = 1 * time.Hour
		}
	}
}

func (m *cfCertManager) syncDNSRecords(ctx context.Context) error {
	ipv4 := m.manualIPv4
	if ipv4 == "" {
		ipv4 = m.detectPublicIP(ctx, "https://api4.ipify.org")
	} else if ip := net.ParseIP(ipv4); ip == nil || ip.To4() == nil {
		return fmt.Errorf("无效的手动 IPv4 地址: %s", ipv4)
	}
	ipv6 := m.manualIPv6
	if ipv6 == "" {
		ipv6 = m.detectPublicIP(ctx, "https://api6.ipify.org")
	} else if ip := net.ParseIP(ipv6); ip == nil || ip.To4() != nil {
		return fmt.Errorf("无效的手动 IPv6 地址: %s", ipv6)
	}
	if ipv4 == "" && ipv6 == "" {
		return errors.New("无法探测或获取公网 IPv4/IPv6 地址")
	}

	var errs []string
	for _, b := range m.bindings {
		if strings.HasPrefix(b.fqdn, "*.") {
			continue
		}
		zoneID, err := m.cfFindZoneID(ctx, b.zone)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", b.fqdn, err))
			continue
		}
		if ipv4 != "" {
			if err := m.cfUpsertAddrRecord(ctx, zoneID, "A", b.fqdn, ipv4); err != nil {
				errs = append(errs, fmt.Sprintf("%s A: %v", b.fqdn, err))
			}
		}
		if ipv6 != "" {
			if err := m.cfUpsertAddrRecord(ctx, zoneID, "AAAA", b.fqdn, ipv6); err != nil {
				errs = append(errs, fmt.Sprintf("%s AAAA: %v", b.fqdn, err))
			}
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func (m *cfCertManager) detectPublicIP(ctx context.Context, endpoint string) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return ""
	}
	c := &http.Client{Timeout: 5 * time.Second}
	resp, err := c.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 128))
	if err != nil {
		return ""
	}
	ipStr := strings.TrimSpace(string(raw))
	if net.ParseIP(ipStr) == nil {
		return ""
	}
	return ipStr
}

func (m *cfCertManager) cfUpsertAddrRecord(ctx context.Context, zoneID, rtype, fqdn, ip string) error {
	var existing []struct {
		ID      string `json:"id"`
		Content string `json:"content"`
		Proxied bool   `json:"proxied"`
	}
	path := fmt.Sprintf("/zones/%s/dns_records?type=%s&name=%s", zoneID, rtype, fqdn)
	if err := m.cfAPI(ctx, http.MethodGet, path, nil, &existing); err != nil {
		return err
	}
	payload := map[string]any{
		"type":    rtype,
		"name":    fqdn,
		"content": ip,
		"ttl":     120,
		"proxied": false,
	}
	if len(existing) > 0 {
		rec := existing[0]
		if rec.Content == ip && !rec.Proxied {
			return nil
		}
		if err := m.cfAPI(ctx, http.MethodPut, "/zones/"+zoneID+"/dns_records/"+rec.ID, payload, nil); err != nil {
			return err
		}
		log.Printf("[dns-cf] 已更新 DNS 记录: %s %s -> %s", fqdn, rtype, ip)
		return nil
	}
	if err := m.cfAPI(ctx, http.MethodPost, "/zones/"+zoneID+"/dns_records", payload, nil); err != nil {
		return err
	}
	log.Printf("[dns-cf] 已自动注册 DNS 记录: %s %s -> %s", fqdn, rtype, ip)
	return nil
}

func (m *cfCertManager) needsRenewal(c *tls.Certificate) bool {
	if c == nil || c.Leaf == nil {
		return true
	}
	if time.Until(c.Leaf.NotAfter) < 30*24*time.Hour {
		return true
	}
	for _, want := range m.domains {
		if !certCoversDomain(c.Leaf, want) {
			return true
		}
	}
	return false
}

func certCoversDomain(leaf *x509.Certificate, want string) bool {
	want = strings.ToLower(strings.TrimSpace(want))
	for _, san := range leaf.DNSNames {
		s := strings.ToLower(san)
		if s == want {
			return true
		}
		if strings.HasPrefix(s, "*.") && !strings.HasPrefix(want, "*.") {
			suffix := s[1:]
			if strings.HasSuffix(want, suffix) && !strings.Contains(strings.TrimSuffix(want, suffix), ".") {
				return true
			}
		}
	}
	return false
}

func (m *cfCertManager) loadOrCreateAccountKey() (*ecdsa.PrivateKey, error) {
	if raw, err := os.ReadFile(m.acctPath); err == nil {
		if blk, _ := pem.Decode(raw); blk != nil {
			if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
				return k, nil
			}
		}
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(m.acctPath, pemBytes, 0o600); err != nil {
		return nil, err
	}
	return k, nil
}

func (m *cfCertManager) renewAndSwap(ctx context.Context) error {
	acctKey, err := m.loadOrCreateAccountKey()
	if err != nil {
		return fmt.Errorf("account key: %w", err)
	}
	cli := &acme.Client{
		Key:          acctKey,
		DirectoryURL: acme.LetsEncryptURL,
	}
	if _, err := cli.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil {
		var ae *acme.Error
		if !errors.Is(err, acme.ErrAccountAlreadyExists) && (!errors.As(err, &ae) || ae.StatusCode != http.StatusConflict) {
			return fmt.Errorf("acme register: %w", err)
		}
	}

	order, err := cli.AuthorizeOrder(ctx, acme.DomainIDs(m.domains...))
	if err != nil {
		return fmt.Errorf("authorize order: %w", err)
	}

	for _, authzURL := range order.AuthzURLs {
		authz, err := cli.GetAuthorization(ctx, authzURL)
		if err != nil {
			return fmt.Errorf("get authz: %w", err)
		}
		if authz.Status == acme.StatusValid {
			continue
		}
		var chal *acme.Challenge
		for _, c := range authz.Challenges {
			if c.Type == "dns-01" {
				chal = c
				break
			}
		}
		if chal == nil {
			return fmt.Errorf("no dns-01 challenge for %s", authz.Identifier.Value)
		}

		txtVal, err := cli.DNS01ChallengeRecord(chal.Token)
		if err != nil {
			return fmt.Errorf("dns01 record: %w", err)
		}
		domainName := strings.TrimPrefix(strings.ToLower(authz.Identifier.Value), "*.")
		fqdn := "_acme-challenge." + domainName

		zoneID, recID, err := m.cfCreateTXTRecord(ctx, domainName, fqdn, txtVal)
		if err != nil {
			return fmt.Errorf("cloudflare create TXT (%s): %w", fqdn, err)
		}
		func() {
			defer func() {
				delCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				if dErr := m.cfDeleteTXTRecord(delCtx, zoneID, recID); dErr != nil {
					log.Printf("[tls-cf] 清理 TXT 记录失败 (%s): %v", fqdn, dErr)
				}
			}()
			waitDNSPropagation(ctx, fqdn, txtVal)
			if _, err = cli.Accept(ctx, chal); err != nil {
				return
			}
			_, err = cli.WaitAuthorization(ctx, authzURL)
		}()
		if err != nil {
			return fmt.Errorf("dns-01 auth (%s): %w", fqdn, err)
		}
	}

	order, err = cli.WaitOrder(ctx, order.URI)
	if err != nil {
		return fmt.Errorf("wait order: %w", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("gen leaf key: %w", err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: m.domains[0]},
		DNSNames: m.domains,
	}, leafKey)
	if err != nil {
		return fmt.Errorf("create csr: %w", err)
	}

	derCerts, _, err := cli.CreateOrderCert(ctx, order.FinalizeURL, csrDER, true)
	if err != nil {
		return fmt.Errorf("finalize order cert: %w", err)
	}

	var certBuf bytes.Buffer
	for _, der := range derCerts {
		if err := pem.Encode(&certBuf, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			return err
		}
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	cert, err := tls.X509KeyPair(certBuf.Bytes(), keyPEM)
	if err != nil {
		return fmt.Errorf("parse issued keypair: %w", err)
	}
	if len(cert.Certificate) > 0 {
		cert.Leaf, _ = x509.ParseCertificate(cert.Certificate[0])
	}

	if err := atomicWriteFile(m.certPath, certBuf.Bytes(), 0o644); err != nil {
		return err
	}
	if err := atomicWriteFile(m.keyPath, keyPEM, 0o600); err != nil {
		return err
	}

	m.current.Store(&cert)
	exp := ""
	if cert.Leaf != nil {
		exp = cert.Leaf.NotAfter.Format(time.RFC3339)
	}
	log.Printf("[tls-cf] 证书签发/续签成功并已热加载！(域名=%v, 过期时间=%s)", m.domains, exp)
	return nil
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func waitDNSPropagation(ctx context.Context, fqdn, want string) {
	deadline := time.Now().Add(45 * time.Second)
	time.Sleep(4 * time.Second)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return
		}
		txts, err := net.DefaultResolver.LookupTXT(ctx, fqdn)
		if err == nil {
			for _, t := range txts {
				if strings.TrimSpace(t) == want {
					time.Sleep(2 * time.Second)
					return
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
	}
}

func (m *cfCertManager) cfAPI(ctx context.Context, method, path string, body any, out any) error {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://api.cloudflare.com/client/v4"+path, r)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+m.cfToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := m.httpCli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	var env struct {
		Success bool `json:"success"`
		Errors  []struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("cloudflare invalid json (http %d): %w", resp.StatusCode, err)
	}
	if !env.Success {
		return fmt.Errorf("cloudflare api error (http %d): %+v", resp.StatusCode, env.Errors)
	}
	if out != nil && len(env.Result) > 0 {
		return json.Unmarshal(env.Result, out)
	}
	return nil
}

func (m *cfCertManager) cfFindZoneID(ctx context.Context, domain string) (string, error) {
	parts := strings.Split(strings.TrimSuffix(strings.ToLower(domain), "."), ".")
	for i := 0; i <= len(parts)-2; i++ {
		cand := strings.Join(parts[i:], ".")
		var zones []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		if err := m.cfAPI(ctx, http.MethodGet, "/zones?name="+cand+"&status=active", nil, &zones); err == nil && len(zones) > 0 {
			return zones[0].ID, nil
		}
	}
	return "", fmt.Errorf("未在 Cloudflare 找到匹配域名 %s 的 Zone", domain)
}

func (m *cfCertManager) cfCreateTXTRecord(ctx context.Context, domain, fqdn, txt string) (string, string, error) {
	zoneID, err := m.cfFindZoneID(ctx, domain)
	if err != nil {
		return "", "", err
	}
	var res struct {
		ID string `json:"id"`
	}
	payload := map[string]any{
		"type":    "TXT",
		"name":    fqdn,
		"content": txt,
		"ttl":     60,
	}
	if err := m.cfAPI(ctx, http.MethodPost, "/zones/"+zoneID+"/dns_records", payload, &res); err != nil {
		return "", "", err
	}
	return zoneID, res.ID, nil
}

func (m *cfCertManager) cfDeleteTXTRecord(ctx context.Context, zoneID, recID string) error {
	if zoneID == "" || recID == "" {
		return nil
	}
	return m.cfAPI(ctx, http.MethodDelete, "/zones/"+zoneID+"/dns_records/"+recID, nil, nil)
}
