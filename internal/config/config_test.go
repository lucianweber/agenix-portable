package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestLoadResolvesGroupsAndDefaultsArmorFalse(t *testing.T) {
	directory := t.TempDir()
	publicKey := testPublicKey(t)
	path := writeConfig(t, directory, fmt.Sprintf(`
version = 1

[identities]
alice = %q
bob = %q

[groups]
operators = ["alice", "bob"]
production = ["operators", "alice"]

[secrets.database]
file = "secrets/database.age"
identities = ["production"]
`, publicKey, publicKey))

	manifest, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	secrets := manifest.ResolvedSecrets()
	if len(secrets) != 1 {
		t.Fatalf("expected one secret, got %d", len(secrets))
	}
	if secrets[0].Armor {
		t.Fatal("omitted armor must default to false")
	}
	if len(secrets[0].PublicKeys) != 1 {
		t.Fatalf("duplicate public keys were not removed: %#v", secrets[0].PublicKeys)
	}
	wantedPath := filepath.Join(directory, "secrets", "database.age")
	if secrets[0].Path != wantedPath {
		t.Fatalf("got path %q, want %q", secrets[0].Path, wantedPath)
	}
	lookedUp, err := manifest.LookupFile(wantedPath)
	if err != nil || lookedUp != secrets[0] {
		t.Fatalf("absolute lookup failed: %#v, %v", lookedUp, err)
	}
}

func TestLoadRejectsInvalidManifests(t *testing.T) {
	publicKey := testPublicKey(t)
	tests := map[string]string{
		"unsupported version": fmt.Sprintf(`version = 2
[identities]
a = %q
[secrets.s]
file = "s.age"
identities = ["a"]
`, publicKey),
		"unknown field": fmt.Sprintf(`version = 1
unexpected = true
[identities]
a = %q
[secrets.s]
file = "s.age"
identities = ["a"]
`, publicKey),
		"path traversal": fmt.Sprintf(`version = 1
[identities]
a = %q
[secrets.s]
file = "../s.age"
identities = ["a"]
`, publicKey),
		"unknown identity": fmt.Sprintf(`version = 1
[identities]
a = %q
[secrets.s]
file = "s.age"
identities = ["missing"]
`, publicKey),
		"group cycle": fmt.Sprintf(`version = 1
[identities]
a = %q
[groups]
one = ["two"]
two = ["one"]
[secrets.s]
file = "s.age"
identities = ["one"]
`, publicKey),
		"duplicate path": fmt.Sprintf(`version = 1
[identities]
a = %q
[secrets.one]
file = "s.age"
identities = ["a"]
[secrets.two]
file = "./s.age"
identities = ["a"]
`, publicKey),
		"case-insensitive duplicate path": fmt.Sprintf(`version = 1
[identities]
a = %q
[secrets.one]
file = "secret.age"
identities = ["a"]
[secrets.two]
file = "Secret.age"
identities = ["a"]
`, publicKey),
	}

	for name, contents := range tests {
		t.Run(name, func(t *testing.T) {
			directory := t.TempDir()
			path := writeConfig(t, directory, contents)
			if _, err := Load(path); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestLoadRejectsSecretPathThroughDirectorySymlink(t *testing.T) {
	directory := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(directory, "secrets")); err != nil {
		t.Fatal(err)
	}
	path := writeConfig(t, directory, fmt.Sprintf(`
version = 1
[identities]
a = %q
[secrets.s]
file = "secrets/value.age"
identities = ["a"]
`, testPublicKey(t)))

	_, err := Load(path)
	if err == nil {
		t.Fatal("expected validation error")
	}
	if !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func testPublicKey(t *testing.T) string {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPublic, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPublic)))
}

func writeConfig(t *testing.T, directory, contents string) string {
	t.Helper()
	path := filepath.Join(directory, "agenix.toml")
	if err := os.WriteFile(path, []byte(strings.TrimSpace(contents)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
