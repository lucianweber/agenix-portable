package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"golang.org/x/crypto/ssh"
)

func TestLoadResolvesGroupsAndDefaultsArmorFalse(t *testing.T) {
	directory := t.TempDir()
	publicKey := testPublicKey(t)
	path := writeConfig(t, directory, fmt.Sprintf(`
version = 1

[recipients]
alice = %q
bob = %q

[groups]
operators = ["alice", "bob"]
production = ["operators", "alice"]

[secrets.database]
file = "secrets/database.age"
recipients = ["production"]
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
[recipients]
a = %q
[secrets.s]
file = "s.age"
recipients = ["a"]
`, publicKey),
		"unknown field": fmt.Sprintf(`version = 1
unexpected = true
[recipients]
a = %q
[secrets.s]
file = "s.age"
recipients = ["a"]
`, publicKey),
		"path traversal": fmt.Sprintf(`version = 1
[recipients]
a = %q
[secrets.s]
file = "../s.age"
recipients = ["a"]
`, publicKey),
		"unknown recipient": fmt.Sprintf(`version = 1
[recipients]
a = %q
[secrets.s]
file = "s.age"
recipients = ["missing"]
`, publicKey),
		"group cycle": fmt.Sprintf(`version = 1
[recipients]
a = %q
[groups]
one = ["two"]
two = ["one"]
[secrets.s]
file = "s.age"
recipients = ["one"]
`, publicKey),
		"duplicate path": fmt.Sprintf(`version = 1
[recipients]
a = %q
[secrets.one]
file = "s.age"
recipients = ["a"]
[secrets.two]
file = "./s.age"
recipients = ["a"]
`, publicKey),
		"case-insensitive duplicate path": fmt.Sprintf(`version = 1
[recipients]
a = %q
[secrets.one]
file = "secret.age"
recipients = ["a"]
[secrets.two]
file = "Secret.age"
recipients = ["a"]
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
[recipients]
a = %q
[secrets.s]
file = "secrets/value.age"
recipients = ["a"]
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

func TestPQAndSSHSecretsInOneManifest(t *testing.T) {
	pq, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	path := writeConfig(t, t.TempDir(), fmt.Sprintf(`version = 1
[recipients]
pq = %q
ssh = %q
[groups]
pq_group = ["pq", "pq"]
[secrets.native]
file = "native.age"
recipients = ["pq_group"]
[secrets.legacy]
file = "legacy.age"
recipients = ["ssh"]
`, pq.Recipient().String(), testPublicKey(t)))
	m, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.ResolvedSecrets()) != 2 {
		t.Fatal("expected both secrets")
	}
}
