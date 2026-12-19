package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/pelletier/go-toml/v2"
)

// CredentialsFileName is the file next to config.toml that holds the proxy
// password (ADR-011, ADR-023). It is kept out of config.toml so the config can be
// shared as is.
const CredentialsFileName = "credentials.toml"

const credentialsHeader = "# gostpx: пароли прокси (ADR-011, ADR-023). Не пересылать и не коммитить.\n" +
	"# Файл доступен только владельцу.\n"

type credentialsFile struct {
	Password string            `toml:"password,omitempty"`
	Profiles map[string]string `toml:"profiles,omitempty"`
}

// CredentialsPath returns the credentials file path for the given config path.
func CredentialsPath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), CredentialsFileName)
}

var osChmod = os.Chmod

func readCredentialsFile(path string) (credentialsFile, error) {
	var cf credentialsFile
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return cf, os.ErrNotExist
	}
	if err != nil {
		return cf, fmt.Errorf("read credentials: %w", err)
	}
	if info, err := os.Stat(path); err == nil && info.Mode().Perm()&0o077 != 0 {
		if err := osChmod(path, 0o600); err != nil {
			return cf, fmt.Errorf("tighten credentials permissions: %w", err)
		}
	}

	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	dec := toml.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cf); err != nil {
		var decodeErr *toml.DecodeError
		if errors.As(err, &decodeErr) {
			row, col := decodeErr.Position()
			return cf, fmt.Errorf("credentials line %d, col %d: %s", row, col, decodeErr.String())
		}
		return cf, fmt.Errorf("decode credentials: %w", err)
	}
	return cf, nil
}

// LoadProfilePassword reads the password for a specific profile.
// Missing file or profile means no password.
// Falls back to top-level password for legacy compatibility or when profile is "default".
func LoadProfilePassword(path, profile string) (string, error) {
	cf, err := readCredentialsFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if cf.Profiles != nil {
		if pwd, ok := cf.Profiles[profile]; ok {
			return pwd, nil
		}
	}
	if profile == "default" || profile == "" || len(cf.Profiles) == 0 {
		return cf.Password, nil
	}
	return "", nil
}

// LoadPassword reads the proxy password. A missing file means no password.
// Permissions wider than 0600 are tightened.
func LoadPassword(path string) (string, error) {
	return LoadProfilePassword(path, "default")
}

// LoadAllPasswords returns a map of all profile passwords.
func LoadAllPasswords(path string) (map[string]string, error) {
	cf, err := readCredentialsFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return make(map[string]string), nil
	}
	if err != nil {
		return nil, err
	}
	res := make(map[string]string)
	if cf.Password != "" {
		res["default"] = cf.Password
	}
	for k, v := range cf.Profiles {
		res[k] = v
	}
	return res, nil
}

// SaveProfilePassword writes the password for a specific profile with 0600 permissions.
func SaveProfilePassword(path, profile, password string) error {
	cf, err := readCredentialsFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if cf.Profiles == nil {
		cf.Profiles = make(map[string]string)
	}

	if password == "" {
		delete(cf.Profiles, profile)
		if profile == "default" {
			cf.Password = ""
		}
	} else {
		cf.Profiles[profile] = password
		if profile == "default" {
			cf.Password = password
		}
	}

	allEmpty := cf.Password == ""
	for _, v := range cf.Profiles {
		if v != "" {
			allEmpty = false
			break
		}
	}

	if allEmpty {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove credentials: %w", err)
		}
		return nil
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}

	body, err := toml.Marshal(cf)
	if err != nil {
		return fmt.Errorf("encode credentials: %w", err)
	}
	data := append([]byte(credentialsHeader), body...)

	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write credentials: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename credentials: %w", err)
	}
	return nil
}

// SavePassword writes the proxy password with 0600 permissions. An empty
// password removes the file, so a proxy without auth never receives an old
// password.
func SavePassword(path, password string) error {
	return SaveProfilePassword(path, "default", password)
}
