//go:build darwin

package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"sorryrkn/internal/selfhost"
)

const (
	serversMagic       = "SRKNSRVV1:"
	serverKeyService   = "io.github.def01d.sorryrkn"
	serverKeyAccount   = "servers-vault-key"
	fallbackSrvKeyName = ".servers-key"
)

type savedServer struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	Host           string            `json:"host"`
	Port           int               `json:"port"`
	User           string            `json:"user"`
	KeyPath        string            `json:"key_path,omitempty"`
	EncPassword    string            `json:"enc_password,omitempty"`
	HasPassword    bool              `json:"has_password,omitempty"`
	Fleet          map[string]string `json:"fleet,omitempty"`
	Nodes          map[string]string `json:"nodes,omitempty"`
	PublicSOCKS    string            `json:"public_socks,omitempty"`
	PublicTelegram string            `json:"public_telegram,omitempty"`
}

type serverPrefs struct {
	SchemaVersion int               `json:"schema_version,omitempty"`
	ActiveID      string            `json:"active_id,omitempty"`
	Servers       []savedServer     `json:"servers,omitempty"`
	ClientID      string            `json:"client_id,omitempty"`
	Pins          map[string]string `json:"pins,omitempty"`
}

func loadOrCreateServerKey(storePath string) ([]byte, error) {
	if out, err := exec.Command("/usr/bin/security", "find-generic-password", "-s", serverKeyService, "-a", serverKeyAccount, "-w").Output(); err == nil {
		if b, decErr := hex.DecodeString(strings.TrimSpace(string(out))); decErr == nil && len(b) == 32 {
			return b, nil
		}
	}
	keyPath := filepath.Join(filepath.Dir(storePath), fallbackSrvKeyName)
	if raw, err := os.ReadFile(keyPath); err == nil {
		if b, decErr := hex.DecodeString(strings.TrimSpace(string(raw))); decErr == nil && len(b) == 32 {
			return b, nil
		}
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	hexKey := hex.EncodeToString(key)
	if err := exec.Command("/usr/bin/security", "add-generic-password", "-U", "-s", serverKeyService, "-a", serverKeyAccount, "-w", hexKey).Run(); err == nil {
		return key, nil
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, []byte(hexKey), 0600); err != nil {
		return nil, err
	}
	return key, nil
}

func encryptString(key []byte, plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plain), nil)
	return base64.StdEncoding.EncodeToString(sealed), nil
}

func decryptString(key []byte, encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("corrupt secret")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func loadServerPrefs(path string) (serverPrefs, error) {
	var prefs serverPrefs
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		cid, cerr := selfhost.NewClientID()
		if cerr != nil {
			cid = "00000000000000000000000000000000"
		}
		return serverPrefs{SchemaVersion: 2, ClientID: cid, Pins: map[string]string{}}, nil
	}
	if err != nil {
		return prefs, err
	}
	if strings.HasPrefix(string(raw), serversMagic) {
		key, kerr := loadOrCreateServerKey(path)
		if kerr != nil {
			return prefs, kerr
		}
		block, berr := aes.NewCipher(key)
		if berr != nil {
			return prefs, berr
		}
		gcm, gerr := cipher.NewGCM(block)
		if gerr != nil {
			return prefs, gerr
		}
		payload := raw[len(serversMagic):]
		if len(payload) < gcm.NonceSize() {
			return prefs, errors.New("повреждён список серверов")
		}
		plain, oerr := gcm.Open(nil, payload[:gcm.NonceSize()], payload[gcm.NonceSize():], []byte(serversMagic))
		if oerr != nil {
			return prefs, oerr
		}
		raw = plain
	}
	if err := json.Unmarshal(raw, &prefs); err != nil {
		return prefs, err
	}
	if prefs.Pins == nil {
		prefs.Pins = map[string]string{}
	}
	if prefs.ClientID == "" {
		prefs.ClientID, _ = selfhost.NewClientID()
	}
	return prefs, nil
}

func saveServerPrefs(path string, prefs serverPrefs) error {
	raw, err := json.Marshal(prefs)
	if err != nil {
		return err
	}
	key, err := loadOrCreateServerKey(path)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	sealed := gcm.Seal(nil, nonce, raw, []byte(serversMagic))
	out := make([]byte, 0, len(serversMagic)+len(nonce)+len(sealed))
	out = append(out, []byte(serversMagic)...)
	out = append(out, nonce...)
	out = append(out, sealed...)

	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, out, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func sanitizeServersForClient(in []savedServer) []savedServer {
	out := make([]savedServer, len(in))
	for i, s := range in {
		copySrv := s
		copySrv.HasPassword = s.EncPassword != ""
		copySrv.EncPassword = ""
		out[i] = copySrv
	}
	return out
}
