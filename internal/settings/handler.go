package settings

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/losoph/gostpx/internal/autostart"
	"github.com/losoph/gostpx/internal/config"
	"github.com/losoph/gostpx/internal/engine"
)

//go:embed assets/*
var Assets embed.FS

var (
	autostartSyncFn  = autostart.Sync
	saveMu           sync.Mutex
	profileNameRegex = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
)

func isValidProfileName(name string) bool {
	return profileNameRegex.MatchString(name)
}

// AssetsFS returns an fs.FS rooted at the assets directory.
func AssetsFS() (fs.FS, error) {
	return fs.Sub(Assets, "assets")
}

// ProfileDTO represents profile information returned to the frontend.
type ProfileDTO struct {
	Name        string `json:"name,omitempty"`
	Type        string `json:"type"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	User        string `json:"user"`
	KeyFile     string `json:"key_file,omitempty"`
	HasPassword bool   `json:"has_password,omitempty"`
}

// SettingsData represents the payload returned to the frontend.
type SettingsData struct {
	ActiveProfile    string       `json:"active_profile"`
	Profiles         []ProfileDTO `json:"profiles"`
	Mode             string       `json:"mode,omitempty"`
	Autostart        bool         `json:"autostart"`
	ProxyType        string       `json:"proxy_type"`
	ProxyHost        string       `json:"proxy_host"`
	ProxyPort        int          `json:"proxy_port"`
	ProxyUser        string       `json:"proxy_user"`
	ProxyKeyFile     string       `json:"proxy_key_file,omitempty"`
	HasPassword      bool         `json:"has_password"`
	CredentialsError string       `json:"credentials_error,omitempty"`
	DNSDoH           string       `json:"dns_doh"`
	ConfigWritable   bool         `json:"config_writable"`
}

// SaveSettingsRequest represents the payload received from the frontend on save.
type SaveSettingsRequest struct {
	ActiveProfile   string                `json:"active_profile,omitempty"`
	DeleteProfile   string                `json:"delete_profile,omitempty"`
	Profiles        map[string]ProfileDTO `json:"profiles,omitempty"`
	Mode            string                `json:"mode,omitempty"`
	Autostart       bool                  `json:"autostart"`
	ProxyType       string                `json:"proxy_type"`
	ProxyHost       string                `json:"proxy_host"`
	ProxyPort       int                   `json:"proxy_port"`
	ProxyUser       string                `json:"proxy_user"`
	ProxyKeyFile    string                `json:"proxy_key_file,omitempty"`
	Password        string                `json:"password"`
	PasswordChanged bool                  `json:"password_changed"`
	ClearPassword   bool                  `json:"clear_password"`
	DNSDoH          string                `json:"dns_doh"`
}

// Options defines settings handler options.
type Options struct {
	ConfigPath  string
	CurrentExec string
	OnSaved     func(changedProxy bool)
}

// CheckRequest represents a proxy connectivity check request.
type CheckRequest struct {
	Profile         string `json:"profile,omitempty"`
	Type            string `json:"type"`
	Host            string `json:"host"`
	Port            int    `json:"port"`
	User            string `json:"user"`
	KeyFile         string `json:"key_file,omitempty"`
	Password        string `json:"password"`
	PasswordChanged bool   `json:"password_changed"`
}

// CheckResponse represents the result of a proxy connectivity check.
type CheckResponse struct {
	OK    bool   `json:"ok"`
	RTTMs int64  `json:"rtt_ms,omitempty"`
	Error string `json:"error,omitempty"`
}

// APIHandler creates an http.Handler that processes /api/settings and /api/check requests.
func APIHandler(configPath, currentExec string) http.Handler {
	return APIHandlerWithOptions(Options{ConfigPath: configPath, CurrentExec: currentExec})
}

// APIHandlerWithOptions creates an http.Handler with custom Options.
func APIHandlerWithOptions(opts Options) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/api/settings", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			handleGetSettings(w, r, opts.ConfigPath)
		case http.MethodPost:
			handleSaveSettings(w, r, opts)
		default:
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/api/check", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		handleCheckConnection(w, r, opts.ConfigPath)
	})

	return mux
}

// Handler returns a combined http.Handler serving both the /api/* endpoints and the embedded frontend assets.
func Handler(configPath, currentExec string) (http.Handler, error) {
	return HandlerWithOptions(Options{ConfigPath: configPath, CurrentExec: currentExec})
}

// HandlerWithOptions returns a combined http.Handler with custom Options.
func HandlerWithOptions(opts Options) (http.Handler, error) {
	subFS, err := AssetsFS()
	if err != nil {
		return nil, fmt.Errorf("assets fs: %w", err)
	}
	fileServer := http.FileServer(http.FS(subFS))
	api := APIHandlerWithOptions(opts)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			api.ServeHTTP(w, r)
			return
		}
		fileServer.ServeHTTP(w, r)
	}), nil
}

// Middleware returns a middleware function compatible with Wails v3 AssetOptions.Middleware.
func Middleware(opts Options) func(http.Handler) http.Handler {
	api := APIHandlerWithOptions(opts)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				api.ServeHTTP(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func decodeJSON(w http.ResponseWriter, r *http.Request, v any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("extra data after JSON object")
	}
	return nil
}

func handleGetSettings(w http.ResponseWriter, r *http.Request, configPath string) {
	cfg, _, err := config.Load(configPath)
	if err != nil || cfg == nil {
		cfg = config.DefaultConfig()
	}

	credPath := config.CredentialsPath(configPath)
	allPasswords, credErr := config.LoadAllPasswords(credPath)
	var credErrStr string
	if credErr != nil {
		credErrStr = credErr.Error()
	}

	activeName := cfg.ActiveProfileName()
	allProfiles := cfg.GetAllProfiles()

	var pNames []string
	for name := range allProfiles {
		pNames = append(pNames, name)
	}
	sort.Strings(pNames)

	var profileDTOs []ProfileDTO
	for _, name := range pNames {
		p := allProfiles[name]
		hasPwd := allPasswords != nil && allPasswords[name] != ""
		profileDTOs = append(profileDTOs, ProfileDTO{
			Name:        name,
			Type:        p.Type,
			Host:        p.Host,
			Port:        p.Port,
			User:        p.User,
			KeyFile:     p.KeyFile,
			HasPassword: hasPwd,
		})
	}

	activeProxy := cfg.Proxy
	if p, ok := allProfiles[activeName]; ok {
		activeProxy = p
	}
	hasActivePwd := allPasswords != nil && allPasswords[activeName] != ""

	data := SettingsData{
		ActiveProfile:    activeName,
		Profiles:         profileDTOs,
		Mode:             cfg.Mode,
		Autostart:        cfg.Autostart,
		ProxyType:        activeProxy.Type,
		ProxyHost:        activeProxy.Host,
		ProxyPort:        activeProxy.Port,
		ProxyUser:        activeProxy.User,
		ProxyKeyFile:     activeProxy.KeyFile,
		HasPassword:      hasActivePwd,
		CredentialsError: credErrStr,
		DNSDoH:           cfg.DNS.DoH,
		ConfigWritable:   cfg.UI.ConfigWritable,
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(data)
}

func handleSaveSettings(w http.ResponseWriter, r *http.Request, opts Options) {
	saveMu.Lock()
	defer saveMu.Unlock()

	configPath := opts.ConfigPath
	currentExec := opts.CurrentExec
	var req SaveSettingsRequest
	if err := decodeJSON(w, r, &req); err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": fmt.Sprintf("invalid JSON: %v", err)})
		return
	}

	// 1. Initial snapshot of config and credentials BEFORE any operations (Items 5, 7, 8)
	var configBackup []byte
	configExisted := true
	if data, err := os.ReadFile(configPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			configExisted = false
		} else {
			// Item 7: abort on non-ErrNotExist before any modifications
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": fmt.Sprintf("read config: %v", err)})
			return
		}
	} else {
		configBackup = data
	}

	var configMode os.FileMode = 0600
	if fi, err := os.Stat(configPath); err == nil && fi.Mode().IsRegular() {
		configMode = fi.Mode().Perm()
	}

	credPath := config.CredentialsPath(configPath)
	var credBackup []byte
	credExisted := true
	if data, err := os.ReadFile(credPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			credExisted = false
		} else {
			// Item 7: abort on non-ErrNotExist before any modifications
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": fmt.Sprintf("read credentials: %v", err)})
			return
		}
	} else {
		credBackup = data
	}

	var credMode os.FileMode = 0600
	if fi, err := os.Stat(credPath); err == nil && fi.Mode().IsRegular() {
		credMode = fi.Mode().Perm() & 0600
	}
	if credMode == 0 {
		credMode = 0600
	}

	rollbackConfig := func() error {
		var errs []string
		if configExisted {
			if err := os.WriteFile(configPath, configBackup, configMode); err != nil {
				errs = append(errs, fmt.Sprintf("restore config: %v", err))
			} else {
				_ = os.Chmod(configPath, configMode)
			}
		} else {
			// Item 5: config did not exist before request, remove created config and any .bak/.tmp
			if err := os.Remove(configPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, fmt.Sprintf("remove created config: %v", err))
			}
		}
		_ = os.Remove(configPath + ".tmp")
		_ = os.Remove(configPath + ".bak")
		if len(errs) > 0 {
			return errors.New(strings.Join(errs, "; "))
		}
		return nil
	}

	rollbackCred := func() error {
		var errs []string
		if credExisted {
			if err := os.WriteFile(credPath, credBackup, 0600); err != nil {
				errs = append(errs, fmt.Sprintf("restore credentials: %v", err))
			} else {
				_ = os.Chmod(credPath, 0600)
			}
		} else {
			if err := os.Remove(credPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, fmt.Sprintf("remove created credentials: %v", err))
			}
		}
		_ = os.Remove(credPath + ".tmp")
		_ = os.Remove(credPath + ".bak")
		if len(errs) > 0 {
			return errors.New(strings.Join(errs, "; "))
		}
		return nil
	}

	applyRollback := func(origErr error) string {
		var rbErrs []string
		if err := rollbackCred(); err != nil {
			rbErrs = append(rbErrs, err.Error())
		}
		if err := rollbackConfig(); err != nil {
			rbErrs = append(rbErrs, err.Error())
		}
		if len(rbErrs) > 0 {
			rbMsg := strings.Join(rbErrs, "; ")
			log.Printf("settings: ошибка сохранения (%v), откат не удался: %s", origErr, rbMsg)
			return fmt.Sprintf("%v (откат не удался: %s)", origErr, rbMsg)
		}
		return origErr.Error()
	}

	// 2. Check existing config for ui.config_writable
	cfg, _, err := config.Load(configPath)
	if errors.Is(err, os.ErrNotExist) {
		def := config.DefaultConfig()
		if err := config.Save(configPath, def); err != nil {
			_ = rollbackConfig()
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": fmt.Sprintf("create config: %v", err)})
			return
		}
		cfg = def
	} else if err != nil && cfg == nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": fmt.Sprintf("read config: %v", err)})
		return
	}

	if cfg != nil && !cfg.UI.ConfigWritable {
		if !configExisted {
			_ = rollbackConfig()
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "Конфигурация защищена от записи (ui.config_writable = false)"})
		return
	}

	// 2b. Handle profile deletion if requested
	if req.DeleteProfile != "" {
		delName := req.DeleteProfile
		if !isValidProfileName(delName) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "некорректное имя профиля"})
			return
		}
		if len(cfg.Profiles) <= 1 {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "нельзя удалить единственный профиль"})
			return
		}

		rawDoc, err := os.ReadFile(configPath)
		if err != nil {
			errMsg := applyRollback(err)
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": errMsg})
			return
		}

		newDoc, err := config.DeleteProfileBytes(rawDoc, delName)
		if err != nil {
			errMsg := applyRollback(err)
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": errMsg})
			return
		}

		activeProfile := cfg.ActiveProfileName()
		activeChanged := (activeProfile == delName)
		if activeChanged {
			var names []string
			for name := range cfg.Profiles {
				if name != delName {
					names = append(names, name)
				}
			}
			sort.Strings(names)
			remaining := "default"
			if len(names) > 0 {
				remaining = names[0]
				for _, n := range names {
					if n == "default" {
						remaining = "default"
						break
					}
				}
			}
			activeProfile = remaining
			updates := map[string]any{
				"active_profile": activeProfile,
			}
			if newP, ok := cfg.Profiles[activeProfile]; ok {
				updates["proxy.type"] = newP.Type
				updates["proxy.host"] = newP.Host
				updates["proxy.port"] = newP.Port
				updates["proxy.user"] = newP.User
				if newP.KeyFile != "" || cfg.Proxy.KeyFile != "" {
					updates["proxy.key_file"] = newP.KeyFile
				}
			}
			newDoc, err = config.UpdateBytes(newDoc, updates)
			if err != nil {
				errMsg := applyRollback(err)
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": errMsg})
				return
			}
		}

		// Delete credentials for deleted profile
		if err := config.SaveProfilePassword(credPath, delName, ""); err != nil {
			errMsg := applyRollback(fmt.Errorf("удаление пароля профиля: %w", err))
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": errMsg})
			return
		}

		// Atomic write config
		tmpFile := configPath + ".tmp"
		if err := os.WriteFile(tmpFile, newDoc, configMode); err != nil {
			errMsg := applyRollback(err)
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": errMsg})
			return
		}
		if err := os.Rename(tmpFile, configPath); err != nil {
			_ = os.Remove(tmpFile)
			errMsg := applyRollback(err)
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": errMsg})
			return
		}

		if opts.OnSaved != nil {
			opts.OnSaved(activeChanged)
		}

		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "deleted_profile": delName, "active_profile": activeProfile})
		return
	}

	profileName := req.ActiveProfile
	if profileName == "" {
		profileName = cfg.ActiveProfileName()
	}
	if profileName == "" {
		profileName = "default"
	}
	if !isValidProfileName(profileName) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "некорректное имя профиля"})
		return
	}

	// 3. Prepare surgical in-place updates map
	reqKeyFile := strings.TrimSpace(req.ProxyKeyFile)
	updates := map[string]any{
		"autostart":      req.Autostart,
		"active_profile": profileName,
		fmt.Sprintf("profiles.%s.type", profileName): req.ProxyType,
		fmt.Sprintf("profiles.%s.host", profileName): req.ProxyHost,
		fmt.Sprintf("profiles.%s.port", profileName): req.ProxyPort,
		fmt.Sprintf("profiles.%s.user", profileName): req.ProxyUser,
		"proxy.type": req.ProxyType,
		"proxy.host": req.ProxyHost,
		"proxy.port": req.ProxyPort,
		"proxy.user": req.ProxyUser,
	}
	var prevActiveKeyFile string
	if cfg != nil {
		prevActiveKeyFile = cfg.Proxy.KeyFile
		if cfg.Profiles != nil {
			if prevP, ok := cfg.Profiles[profileName]; ok && prevP.KeyFile != "" {
				prevActiveKeyFile = prevP.KeyFile
			}
		}
	}
	if reqKeyFile != "" || prevActiveKeyFile != "" {
		updates[fmt.Sprintf("profiles.%s.key_file", profileName)] = reqKeyFile
		updates["proxy.key_file"] = reqKeyFile
	}
	if len(req.Profiles) > 0 {
		for pName, pData := range req.Profiles {
			if !isValidProfileName(pName) || pName == profileName {
				continue
			}
			updates[fmt.Sprintf("profiles.%s.type", pName)] = pData.Type
			updates[fmt.Sprintf("profiles.%s.host", pName)] = pData.Host
			updates[fmt.Sprintf("profiles.%s.port", pName)] = pData.Port
			updates[fmt.Sprintf("profiles.%s.user", pName)] = pData.User
			pKeyFile := strings.TrimSpace(pData.KeyFile)
			var prevPKeyFile string
			if cfg != nil && cfg.Profiles != nil {
				prevPKeyFile = cfg.Profiles[pName].KeyFile
			}
			if pKeyFile != "" || prevPKeyFile != "" {
				updates[fmt.Sprintf("profiles.%s.key_file", pName)] = pKeyFile
			}
		}
	}
	if req.Mode != "" {
		updates["mode"] = req.Mode
	}
	if strings.TrimSpace(req.DNSDoH) != "" {
		updates["dns.doh"] = req.DNSDoH
	}

	// 4. Update password in credentials.toml (ADR-011, ADR-023)
	var saveCredErr error
	passwordCleared := false
	if req.ClearPassword {
		saveCredErr = config.SaveProfilePassword(credPath, profileName, "")
		passwordCleared = true
	} else if req.PasswordChanged && req.Password != "" {
		saveCredErr = config.SaveProfilePassword(credPath, profileName, req.Password)
	}

	if saveCredErr != nil {
		errMsg := applyRollback(fmt.Errorf("сохранение пароля: %w", saveCredErr))
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": errMsg})
		return
	}

	// 5. Update config file surgically preserving comments byte-for-byte
	if err := config.UpdateFile(configPath, updates); err != nil {
		errMsg := applyRollback(err)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if errors.Is(err, config.ErrConfigReadOnly) {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "Конфигурация защищена от записи (ui.config_writable = false)"})
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": fmt.Sprintf("Ошибка сохранения: %s", errMsg)})
		return
	}

	// 6. Sync autostart if requested and currentExec is known
	if currentExec != "" {
		if _, err := autostartSyncFn(req.Autostart, currentExec); err != nil {
			errMsg := applyRollback(fmt.Errorf("синхронизация автозапуска: %w", err))
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": errMsg})
			return
		}
	}

	// 7. Check if proxy or credentials changed and invoke OnSaved callback
	changedProxy := false
	if cfg == nil {
		changedProxy = true
	} else {
		var curP config.ProxyConfig
		hasP := false
		if cfg.Profiles != nil {
			curP, hasP = cfg.Profiles[profileName]
		}
		if !hasP {
			curP = cfg.Proxy
		}
		if cfg.ActiveProfileName() != profileName ||
			curP.Type != req.ProxyType ||
			curP.Host != req.ProxyHost ||
			curP.Port != req.ProxyPort ||
			curP.User != req.ProxyUser ||
			curP.KeyFile != reqKeyFile ||
			(req.Mode != "" && cfg.Mode != req.Mode) {
			changedProxy = true
		}
	}
	if req.ClearPassword && credExisted && len(credBackup) > 0 {
		changedProxy = true
	}
	if req.PasswordChanged && req.Password != "" {
		changedProxy = true
	}
	if passwordCleared && credExisted && len(credBackup) > 0 {
		changedProxy = true
	}

	if opts.OnSaved != nil {
		opts.OnSaved(changedProxy)
	}

	resp := map[string]any{"success": true}
	if passwordCleared {
		resp["password_cleared"] = true
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(resp)
}

func handleCheckConnection(w http.ResponseWriter, r *http.Request, configPath string) {
	var req CheckRequest
	if err := decodeJSON(w, r, &req); err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(CheckResponse{
			OK:    false,
			Error: fmt.Sprintf("invalid JSON: %v", err),
		})
		return
	}

	host := strings.TrimSpace(req.Host)
	port := req.Port
	proxyType := strings.TrimSpace(req.Type)
	user := strings.TrimSpace(req.User)
	keyFile := strings.TrimSpace(req.KeyFile)

	cfg, _, _ := config.Load(configPath)

	pName := req.Profile
	if pName == "" && cfg != nil {
		pName = cfg.ActiveProfileName()
	}

	if host == "" || port <= 0 {
		if cfg != nil {
			targetProxy := cfg.Proxy
			if pName != "" && cfg.Profiles != nil {
				if prof, ok := cfg.Profiles[pName]; ok {
					targetProxy = prof
				}
			}
			if host == "" {
				host = targetProxy.Host
			}
			if port <= 0 {
				port = targetProxy.Port
			}
			if proxyType == "" {
				proxyType = targetProxy.Type
			}
			if user == "" {
				user = targetProxy.User
			}
			if keyFile == "" {
				keyFile = targetProxy.KeyFile
			}
		}
	}

	if proxyType == "" {
		proxyType = config.ProxyTypeSOCKS5
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if host == "" || port <= 0 {
		_ = json.NewEncoder(w).Encode(CheckResponse{
			OK:    false,
			Error: "хост или порт не указаны",
		})
		return
	}

	var plainSecret string
	if req.PasswordChanged {
		plainSecret = req.Password
	} else {
		credPath := config.CredentialsPath(configPath)
		pwd, err := config.LoadProfilePassword(credPath, pName)
		if err != nil {
			_ = json.NewEncoder(w).Encode(CheckResponse{
				OK:    false,
				Error: fmt.Sprintf("ошибка чтения пароля: %v", err),
			})
			return
		}
		plainSecret = pwd
	}

	pCfg := config.ProxyConfig{
		Type:    proxyType,
		Host:    host,
		Port:    port,
		User:    user,
		KeyFile: keyFile,
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	rtt, err := engine.VerifyUpstream(ctx, pCfg, plainSecret, 5*time.Second)
	if err != nil {
		_ = json.NewEncoder(w).Encode(CheckResponse{
			OK:    false,
			Error: err.Error(),
		})
		return
	}

	_ = json.NewEncoder(w).Encode(CheckResponse{
		OK:    true,
		RTTMs: rtt.Milliseconds(),
	})
}
