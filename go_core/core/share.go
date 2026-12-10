package core

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"
)

const sharePrefix = "mcvpn1:"

type sharePayload struct {
	URL   string `json:"u"`
	Token string `json:"t"`
	Exp   int64  `json:"exp"`
	Ver   int    `json:"v"`
}

type ShareEncryptResult struct {
	OK     bool   `json:"ok"`
	Cipher string `json:"cipher,omitempty"`
	Exp    int64  `json:"exp,omitempty"`
	Error  string `json:"error,omitempty"`
}

type ShareDecryptResult struct {
	OK    bool   `json:"ok"`
	URL   string `json:"url,omitempty"`
	Token string `json:"token,omitempty"`
	Exp   int64  `json:"exp,omitempty"`
	Error string `json:"error,omitempty"`
}

func deriveShareKey() []byte {
	sum := sha256.Sum256([]byte("multi_bypass::share_config_v1::buweb"))
	return sum[:]
}

func EncryptShareConfig(apiURL, token string, ttlSeconds int64) ShareEncryptResult {
	u := strings.TrimSpace(apiURL)
	t := strings.TrimSpace(token)
	if u == "" {
		return ShareEncryptResult{OK: false, Error: "API 地址不能为空"}
	}
	var exp int64
	if ttlSeconds > 0 {
		exp = time.Now().Unix() + ttlSeconds
	}
	raw, err := json.Marshal(sharePayload{
		URL:   u,
		Token: t,
		Exp:   exp,
		Ver:   1,
	})
	if err != nil {
		return ShareEncryptResult{OK: false, Error: err.Error()}
	}

	block, err := aes.NewCipher(deriveShareKey())
	if err != nil {
		return ShareEncryptResult{OK: false, Error: err.Error()}
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return ShareEncryptResult{OK: false, Error: err.Error()}
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return ShareEncryptResult{OK: false, Error: err.Error()}
	}
	sealed := gcm.Seal(nonce, nonce, raw, nil)
	return ShareEncryptResult{
		OK:     true,
		Cipher: sharePrefix + base64.RawURLEncoding.EncodeToString(sealed),
		Exp:    exp,
	}
}

func DecryptShareConfig(cipherText string) ShareDecryptResult {
	s := strings.TrimSpace(cipherText)
	if !strings.HasPrefix(s, sharePrefix) {
		return ShareDecryptResult{OK: false, Error: "无效的分享密文格式"}
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, sharePrefix))
	if err != nil {
		return ShareDecryptResult{OK: false, Error: "密文解码失败"}
	}
	block, err := aes.NewCipher(deriveShareKey())
	if err != nil {
		return ShareDecryptResult{OK: false, Error: err.Error()}
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return ShareDecryptResult{OK: false, Error: err.Error()}
	}
	ns := gcm.NonceSize()
	if len(raw) <= ns {
		return ShareDecryptResult{OK: false, Error: errors.New("密文长度无效").Error()}
	}
	plain, err := gcm.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return ShareDecryptResult{OK: false, Error: "密文校验失败或已被篡改"}
	}
	var p sharePayload
	if err := json.Unmarshal(plain, &p); err != nil {
		return ShareDecryptResult{OK: false, Error: "密文载荷解析失败"}
	}
	if p.Exp > 0 && time.Now().Unix() > p.Exp {
		return ShareDecryptResult{OK: false, Error: "分享密文已过期"}
	}
	return ShareDecryptResult{
		OK:    true,
		URL:   p.URL,
		Token: p.Token,
		Exp:   p.Exp,
	}
}

func EncryptShareConfigJSON(apiURL, token string, ttlSeconds int64) string {
	b, _ := json.Marshal(EncryptShareConfig(apiURL, token, ttlSeconds))
	return string(b)
}

func DecryptShareConfigJSON(cipherText string) string {
	b, _ := json.Marshal(DecryptShareConfig(cipherText))
	return string(b)
}
