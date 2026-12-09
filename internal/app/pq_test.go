package app

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/lucianweber/agenix-portable/internal/ageio"
)

func TestMigrateSSHToPQ(t *testing.T) {
	for _, armor := range []bool{false, true} {
		t.Run(fmt.Sprint(armor), func(t *testing.T) {
			dir := t.TempDir()
			pub, oldPath := writeSSHKeyPair(t, dir)
			cfg, secret := filepath.Join(dir, "agenix.toml"), filepath.Join(dir, "secret.age")
			writeManifest(t, cfg, pub, "secret.age", fmt.Sprintf("armor = %t", armor))
			code, _, stderr := runNonInteractive(t, []string{"-e", secret, "-c", cfg}, "original")
			if code != 0 || strings.Count(stderr, "warning:") != 1 {
				t.Fatalf("create: %d %s", code, stderr)
			}
			pq, err := age.GenerateHybridIdentity()
			if err != nil {
				t.Fatal(err)
			}
			newPath := filepath.Join(dir, "pq.txt")
			if err := os.WriteFile(newPath, []byte(pq.String()), 0600); err != nil {
				t.Fatal(err)
			}
			writeManifest(t, cfg, pq.Recipient().String(), "secret.age", fmt.Sprintf("armor = %t", armor))
			code, _, stderr = runNonInteractive(t, []string{"-r", "-c", cfg, "-i", oldPath}, "")
			if code != 0 || strings.Contains(stderr, "warning:") {
				t.Fatalf("rekey: %d %s", code, stderr)
			}
			assertDecrypts(t, cfg, secret, newPath, "original")
			code, _, _ = runNonInteractive(t, []string{"-d", secret, "-c", cfg, "-i", oldPath}, "")
			if code == 0 {
				t.Fatal("old SSH key still decrypts")
			}
			code, _, stderr = runNonInteractive(t, []string{"-e", secret, "-c", cfg, "-i", newPath}, "edited")
			if code != 0 {
				t.Fatal(stderr)
			}
			assertDecrypts(t, cfg, secret, newPath, "edited")
			assertArmor(t, secret, armor)
			// Direct upstream API decrypts output, and its output is accepted by the app.
			contents, err := os.ReadFile(secret)
			if err != nil {
				t.Fatal(err)
			}
			var plain bytes.Buffer
			if err := ageio.Decrypt(context.Background(), &plain, bytes.NewReader(contents), []age.Identity{pq}); err != nil {
				t.Fatal(err)
			}
			var b bytes.Buffer
			w, err := age.Encrypt(&b, pq.Recipient())
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.WriteString(w, "upstream")
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(secret, b.Bytes(), 0600); err != nil {
				t.Fatal(err)
			}
			assertDecrypts(t, cfg, secret, newPath, "upstream")
		})
	}
}

func TestPQDiscoveryAndExplicitOverride(t *testing.T) {
	home := t.TempDir()
	pq, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	keyDir := filepath.Join(home, ".config", "agenix")
	if err := os.MkdirAll(keyDir, 0700); err != nil {
		t.Fatal(err)
	}
	r, err := age.NewScryptRecipient("pass")
	if err != nil {
		t.Fatal(err)
	}
	r.SetWorkFactor(1)
	var container bytes.Buffer
	w, err := age.Encrypt(&container, r)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(w, pq.String())
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, "keys.age"), container.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, secret := filepath.Join(home, "agenix.toml"), filepath.Join(home, "secret.age")
	writeManifest(t, cfg, pq.Recipient().String(), "secret.age", "")
	code, _, stderr := runNonInteractive(t, []string{"-e", secret, "-c", cfg}, "data")
	if code != 0 {
		t.Fatal(stderr)
	}
	runtime := testRuntime(strings.NewReader(""))
	runtime.UserHomeDir = func() (string, error) { return home, nil }
	prompts := 0
	runtime.PromptSecret = func(string) ([]byte, error) { prompts++; return []byte("pass"), nil }
	// Two secrets force reuse of the cached encrypted identity during one command.
	configBytes, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	configBytes = append(configBytes, []byte("\n[secrets.second]\nfile = \"second.age\"\nrecipients = [\"test\"]\n")...)
	if err := os.WriteFile(cfg, configBytes, 0600); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "second.age"), contents, 0600); err != nil {
		t.Fatal(err)
	}
	if code := Run(context.Background(), []string{"-r", "-c", cfg}, "test", runtime); code != 0 {
		t.Fatal(runtime.Stderr)
	}
	if prompts != 1 {
		t.Fatalf("prompts=%d", prompts)
	}
	_, wrong := writeSSHKeyPair(t, home)
	runtime.Stdout = &bytes.Buffer{}
	runtime.Stderr = &bytes.Buffer{}
	if code := Run(context.Background(), []string{"-d", secret, "-c", cfg, "-i", wrong}, "test", runtime); code == 0 {
		t.Fatal("explicit identity did not replace defaults")
	}
}

func TestSSHWarningsAndMixedConfigPreserveCiphertext(t *testing.T) {
	dir := t.TempDir()
	pub, key := writeSSHKeyPair(t, dir)
	pq, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	cfg, secret := filepath.Join(dir, "agenix.toml"), filepath.Join(dir, "secret.age")
	writeManifest(t, cfg, pub, "secret.age", "")
	code, _, stderr := runNonInteractive(t, []string{"-e", secret, "-c", cfg}, "data")
	if code != 0 {
		t.Fatal(stderr)
	}
	before, err := os.ReadFile(secret)
	if err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runNonInteractive(t, []string{"-e", secret, "-c", cfg, "-i", key}, "data")
	if code != 0 || strings.Contains(stderr, "warning:") {
		t.Fatalf("unchanged: %d %s", code, stderr)
	}
	configBytes, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	configBytes = append(configBytes, []byte("\n[secrets.second]\nfile = \"second.age\"\nrecipients = [\"test\"]\n")...)
	if err := os.WriteFile(cfg, configBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "second.age"), before, 0600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runNonInteractive(t, []string{"-r", "-c", cfg, "-i", key}, "")
	if code != 0 || strings.Count(stderr, "warning:") != 1 {
		t.Fatalf("rekey warning: %d %s", code, stderr)
	}
	before, err = os.ReadFile(secret)
	if err != nil {
		t.Fatal(err)
	}
	mixed := fmt.Sprintf("version = 1\n[recipients]\nold = %q\nnew = %q\n[groups]\nall = [\"old\", \"new\"]\n[secrets.s]\nfile = \"secret.age\"\nrecipients = [\"all\"]\n", pub, pq.Recipient().String())
	if err := os.WriteFile(cfg, []byte(mixed), 0600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runNonInteractive(t, []string{"-r", "-c", cfg, "-i", key}, "")
	if code == 0 || !strings.Contains(stderr, "cannot mix") {
		t.Fatalf("mixed: %d %s", code, stderr)
	}
	after, err := os.ReadFile(secret)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("changed ciphertext on validation error")
	}
	// An incorrect old identity also leaves ciphertext untouched.
	writeManifest(t, cfg, pq.Recipient().String(), "secret.age", "")
	wrong := filepath.Join(dir, "wrong.txt")
	if err := os.WriteFile(wrong, []byte(pq.String()), 0600); err != nil {
		t.Fatal(err)
	}
	code, _, _ = runNonInteractive(t, []string{"-r", "-c", cfg, "-i", wrong}, "")
	if code == 0 {
		t.Fatal("wrong key accepted")
	}
	after, err = os.ReadFile(secret)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("changed ciphertext on decrypt error")
	}
}
