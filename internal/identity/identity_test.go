package identity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/lucianweber/agenix-portable/internal/ageio"
)

func TestLoadEncryptedOpenSSHIdentity(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(private, "test", []byte("correct horse"))
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	identityPath := filepath.Join(directory, "id_ed25519")
	if err := os.WriteFile(identityPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}

	prompted := 0
	identities, err := Load([]string{identityPath}, func(label string) ([]byte, error) {
		prompted++
		if !strings.Contains(label, identityPath) {
			t.Fatalf("prompt does not name identity: %q", label)
		}
		return []byte("correct horse"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sshPublic, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPublic)))
	var encrypted bytes.Buffer
	if err := ageio.Encrypt(context.Background(), &encrypted, strings.NewReader("secret"), []string{publicKey}, false); err != nil {
		t.Fatal(err)
	}
	var decrypted bytes.Buffer
	if err := ageio.Decrypt(context.Background(), &decrypted, bytes.NewReader(encrypted.Bytes()), identities); err != nil {
		t.Fatal(err)
	}
	if decrypted.String() != "secret" || prompted != 1 {
		t.Fatalf("decrypted=%q prompted=%d", decrypted.String(), prompted)
	}
}
