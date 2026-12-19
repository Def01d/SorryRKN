//go:build darwin

package tunnel

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	maxLibrary         = 32 << 20
	keychainService    = "io.github.def01d.sorryrkn"
	keychainAccount    = "vault-key"
	vaultMagicHeader   = "SRKNMACV1:"
	fallbackKeyFilename = ".vault-key"
)

func loadOrCreateVaultKey(vaultPath string) ([]byte, error) {
	if out, err := exec.Command("/usr/bin/security", "find-generic-password", "-s", keychainService, "-a", keychainAccount, "-w").Output(); err == nil {
		rawHex := strings.TrimSpace(string(out))
		if b, decErr := hex.DecodeString(rawHex); decErr == nil && len(b) == 32 {
			return b, nil
		}
	}

	keyPath := filepath.Join(filepath.Dir(vaultPath), fallbackKeyFilename)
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

	// Prefer macOS Keychain; keep a 0600 fallback file only if Keychain is unavailable (e.g. headless CI).
	if err := exec.Command("/usr/bin/security", "add-generic-password", "-U", "-s", keychainService, "-a", keychainAccount, "-w", hexKey).Run(); err == nil {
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

func Load(path string) (Library, error) {
	var lib Library
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return lib, nil
	}
	if err != nil {
		return lib, err
	}
	defer f.Close()

	b, err := io.ReadAll(io.LimitReader(f, maxLibrary+4097))
	if err != nil {
		return lib, err
	}
	if len(b) == 0 || len(b) > maxLibrary+4096 {
		return lib, errors.New("неверный размер хранилища VPN")
	}

	if !strings.HasPrefix(string(b), vaultMagicHeader) {
		if err := json.Unmarshal(b, &lib); err != nil {
			return Library{}, errors.New("повреждено хранилище VPN")
		}
		return lib, nil
	}

	key, err := loadOrCreateVaultKey(path)
	if err != nil {
		return Library{}, errors.New("не удалось получить ключ Keychain для хранилища VPN")
	}
	payload := b[len(vaultMagicHeader):]
	block, err := aes.NewCipher(key)
	if err != nil {
		return Library{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return Library{}, err
	}
	if len(payload) < gcm.NonceSize() {
		return Library{}, errors.New("повреждено хранилище VPN")
	}
	nonce := payload[:gcm.NonceSize()]
	ciphertext := payload[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ciphertext, []byte(vaultMagicHeader))
	if err != nil {
		return Library{}, errors.New("хранилище VPN не открывается для текущего пользователя")
	}
	defer clear(plain)
	if err := json.Unmarshal(plain, &lib); err != nil {
		return Library{}, errors.New("повреждено хранилище VPN")
	}
	return lib, nil
}

func Save(path string, lib Library) error {
	raw, err := json.Marshal(lib)
	if err != nil {
		return err
	}
	defer clear(raw)
	if len(raw) > maxLibrary {
		return errors.New("хранилище VPN превышает 32 МиБ")
	}

	key, err := loadOrCreateVaultKey(path)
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
	sealed := gcm.Seal(nil, nonce, raw, []byte(vaultMagicHeader))

	out := make([]byte, 0, len(vaultMagicHeader)+len(nonce)+len(sealed))
	out = append(out, []byte(vaultMagicHeader)...)
	out = append(out, nonce...)
	out = append(out, sealed...)

	dir := filepath.Dir(path)
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".vpn-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(out)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}
