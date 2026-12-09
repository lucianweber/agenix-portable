package config

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/lucianweber/agenix-portable/internal/recipient"
	"github.com/pelletier/go-toml/v2"
)

const CurrentVersion = 1

// Manifest is the public agenix.toml schema.
type Manifest struct {
	Version    int                 `toml:"version"`
	Recipients map[string]string   `toml:"recipients"`
	Groups     map[string][]string `toml:"groups"`
	Secrets    map[string]Secret   `toml:"secrets"`

	path      string
	directory string
	resolved  []*ResolvedSecret
	byPath    map[string]*ResolvedSecret
}

// Secret describes one encrypted file. Armor defaults to false when omitted.
type Secret struct {
	File       string   `toml:"file"`
	Recipients []string `toml:"recipients"`
	Armor      bool     `toml:"armor"`
}

// ResolvedSecret is a validated secret rule with expanded recipient public keys.
type ResolvedSecret struct {
	Name       string
	File       string
	Path       string
	PublicKeys []string
	Armor      bool
}

func Load(path string) (*Manifest, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve config path: %w", err)
	}

	f, err := os.Open(absPath)
	if err != nil {
		return nil, fmt.Errorf("open config %q: %w", path, err)
	}
	defer f.Close()

	var manifest Manifest
	decoder := toml.NewDecoder(f).DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	manifest.path = absPath
	manifest.directory = filepath.Dir(absPath)
	if err := manifest.validate(); err != nil {
		return nil, fmt.Errorf("validate config %q: %w", path, err)
	}
	return &manifest, nil
}

func (m *Manifest) Path() string { return m.path }

func (m *Manifest) Directory() string { return m.directory }

func (m *Manifest) ResolvedSecrets() []*ResolvedSecret {
	return append([]*ResolvedSecret(nil), m.resolved...)
}

func (m *Manifest) LookupFile(file string) (*ResolvedSecret, error) {
	absPath, err := filepath.Abs(file)
	if err != nil {
		return nil, fmt.Errorf("resolve secret path %q: %w", file, err)
	}
	absPath = filepath.Clean(absPath)
	secret, ok := m.byPath[absPath]
	if !ok {
		return nil, fmt.Errorf("there is no rule for %s in %s", file, m.path)
	}
	return secret, nil
}

func (m *Manifest) validate() error {
	if m.Version != CurrentVersion {
		return fmt.Errorf("unsupported version %d (expected %d)", m.Version, CurrentVersion)
	}
	if len(m.Recipients) == 0 {
		return fmt.Errorf("at least one recipient is required")
	}
	if len(m.Secrets) == 0 {
		return fmt.Errorf("at least one secret is required")
	}

	for name, publicKey := range m.Recipients {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("recipient names must not be empty")
		}
		if _, exists := m.Groups[name]; exists {
			return fmt.Errorf("%q is both a recipient and a group", name)
		}
		if _, err := recipient.Parse(strings.TrimSpace(publicKey)); err != nil {
			return fmt.Errorf("recipient %q is not a supported public key: %w", name, err)
		}
	}

	for name := range m.Groups {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("group names must not be empty")
		}
	}

	m.resolved = make([]*ResolvedSecret, 0, len(m.Secrets))
	m.byPath = make(map[string]*ResolvedSecret, len(m.Secrets))
	duplicatePaths := make(map[string]*ResolvedSecret, len(m.Secrets))
	for name, secret := range m.Secrets {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("secret names must not be empty")
		}
		if strings.TrimSpace(secret.File) == "" {
			return fmt.Errorf("secret %q has an empty file", name)
		}
		if filepath.IsAbs(secret.File) {
			return fmt.Errorf("secret %q file must be relative to the config directory", name)
		}
		cleanFile := filepath.Clean(secret.File)
		if cleanFile == "." || cleanFile == ".." || strings.HasPrefix(cleanFile, ".."+string(filepath.Separator)) {
			return fmt.Errorf("secret %q file escapes the config directory", name)
		}
		absPath := filepath.Clean(filepath.Join(m.directory, cleanFile))
		rel, err := filepath.Rel(m.directory, absPath)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("secret %q file escapes the config directory", name)
		}
		if err := rejectSymlinkComponents(m.directory, cleanFile); err != nil {
			return fmt.Errorf("secret %q file is unsafe: %w", name, err)
		}
		// Reject case-only differences on every platform so the same portable
		// config cannot become ambiguous on a case-insensitive filesystem.
		duplicatePathKey := strings.ToLower(absPath)
		if previous, exists := duplicatePaths[duplicatePathKey]; exists {
			return fmt.Errorf("secrets %q and %q resolve to the same file", previous.Name, name)
		}
		if len(secret.Recipients) == 0 {
			return fmt.Errorf("secret %q must reference at least one recipient or group", name)
		}

		keys, err := m.expand(secret.Recipients)
		if err != nil {
			return fmt.Errorf("secret %q: %w", name, err)
		}
		if _, err := recipient.ParseSet(keys); err != nil {
			return fmt.Errorf("secret %q: %w", name, err)
		}
		resolved := &ResolvedSecret{
			Name:       name,
			File:       filepath.ToSlash(cleanFile),
			Path:       absPath,
			PublicKeys: keys,
			Armor:      secret.Armor,
		}
		m.resolved = append(m.resolved, resolved)
		m.byPath[absPath] = resolved
		duplicatePaths[duplicatePathKey] = resolved
	}

	sort.Slice(m.resolved, func(i, j int) bool {
		return m.resolved[i].Path < m.resolved[j].Path
	})
	return nil
}

func rejectSymlinkComponents(directory, relative string) error {
	path := directory
	for _, component := range strings.Split(relative, string(filepath.Separator)) {
		path = filepath.Join(path, component)
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			// Descendants cannot exist once the first missing component is found.
			return nil
		}
		if err != nil {
			return fmt.Errorf("inspect path component %q: %w", path, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("path component %q is a symbolic link", path)
		}
	}
	return nil
}

func (m *Manifest) expand(references []string) ([]string, error) {
	var keys []string
	seenKeys := make(map[string]bool)
	visiting := make(map[string]bool)
	var visit func(string) error
	visit = func(name string) error {
		if publicKey, ok := m.Recipients[name]; ok {
			publicKey = strings.TrimSpace(publicKey)
			if !seenKeys[publicKey] {
				seenKeys[publicKey] = true
				keys = append(keys, publicKey)
			}
			return nil
		}
		members, ok := m.Groups[name]
		if !ok {
			return fmt.Errorf("unknown recipient or group %q", name)
		}
		if visiting[name] {
			return fmt.Errorf("recipient group cycle involving %q", name)
		}
		visiting[name] = true
		for _, member := range members {
			if err := visit(member); err != nil {
				return err
			}
		}
		delete(visiting, name)
		return nil
	}

	for _, reference := range references {
		if err := visit(reference); err != nil {
			return nil, err
		}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("recipient expansion produced no public keys")
	}
	return keys, nil
}
