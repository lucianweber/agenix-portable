package identity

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
	"filippo.io/age/armor"

	"github.com/lucianweber/agenix-portable/internal/ageio"
)

func pqKey(t *testing.T) *age.HybridIdentity {
	t.Helper()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func protect(t *testing.T, data string, armored bool) []byte {
	t.Helper()
	r, err := age.NewScryptRecipient("test-pass")
	if err != nil {
		t.Fatal(err)
	}
	r.SetWorkFactor(1)
	var b bytes.Buffer
	var out io.Writer = &b
	var a io.WriteCloser
	if armored {
		a = armor.NewWriter(out)
		out = a
	}
	w, err := age.Encrypt(out, r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(w, data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if a != nil {
		if err := a.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return b.Bytes()
}

func writeIdentity(t *testing.T, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(p, data, 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestNativeIdentityFiles(t *testing.T) {
	id, other := pqKey(t), pqKey(t)
	text := "# generated identity\n\n" + other.String() + "\n" + id.String() + "\n"
	for _, format := range []string{"plain", "binary", "armor"} {
		t.Run(format, func(t *testing.T) {
			contents := []byte(text)
			if format != "plain" {
				contents = protect(t, text, format == "armor")
			}
			path := writeIdentity(t, contents)
			prompts := 0
			ids, err := Load([]string{path}, func(label string) ([]byte, error) {
				prompts++
				if !strings.Contains(label, path) {
					t.Fatal("missing path in prompt")
				}
				return []byte("test-pass"), nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if prompts != 0 {
				t.Fatal("prompted eagerly")
			}
			for _, armored := range []bool{false, true} {
				var ciphertext bytes.Buffer
				if err := ageio.Encrypt(context.Background(), &ciphertext, strings.NewReader("secret"), []string{id.Recipient().String()}, armored); err != nil {
					t.Fatal(err)
				}
				var plain bytes.Buffer
				if err := ageio.Decrypt(context.Background(), &plain, &ciphertext, ids); err != nil {
					t.Fatal(err)
				}
				if plain.String() != "secret" {
					t.Fatal("wrong plaintext")
				}
			}
			want := 1
			if format == "plain" {
				want = 0
			}
			if prompts != want {
				t.Fatalf("prompts=%d want %d", prompts, want)
			}
		})
	}
}

func TestEncryptedNativeFailures(t *testing.T) {
	id := pqKey(t)
	legacy, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	tampered := protect(t, id.String(), false)
	tampered[len(tampered)-1] ^= 1
	var recipientContainer bytes.Buffer
	w, err := age.Encrypt(&recipientContainer, id.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(w, id.String())
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name     string
		contents []byte
		prompt   Prompt
		want     string
	}{
		{"wrong passphrase", protect(t, id.String(), false), func(string) ([]byte, error) { return []byte("wrong"), nil }, "incorrect passphrase"},
		{"no prompt", protect(t, id.String(), false), nil, "no prompt"},
		{"failed prompt", protect(t, id.String(), false), func(string) ([]byte, error) { return nil, fmt.Errorf("no terminal") }, "no terminal"},
		{"tampering", tampered, func(string) ([]byte, error) { return []byte("test-pass"), nil }, "authenticate"},
		{"legacy", protect(t, legacy.String(), false), func(string) ([]byte, error) { return []byte("test-pass"), nil }, "X25519"},
		{"malformed", []byte("age-encryption invalid"), nil, "header"},
		{"recipient container", recipientContainer.Bytes(), nil, "passphrase"},
		{"nested", protect(t, string(protect(t, id.String(), true)), false), func(string) ([]byte, error) { return []byte("test-pass"), nil }, "invalid identity"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ids, err := Load([]string{writeIdentity(t, tc.contents)}, tc.prompt)
			if err != nil {
				t.Fatal(err)
			}
			var b bytes.Buffer
			w, err := age.Encrypt(&b, id.Recipient())
			if err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			err = ageio.Decrypt(context.Background(), io.Discard, &b, ids)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %s", err, tc.want)
			}
		})
	}
}

func TestNativeValidationAndLimits(t *testing.T) {
	legacy, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range []string{"", "# empty\n", legacy.String(), "AGE-SECRET-KEY-PQ-1PRIVATE-SENTINEL", strings.Repeat("x", privateKeySizeLimit+1)} {
		_, err := Load([]string{writeIdentity(t, []byte(data))}, nil)
		if err == nil {
			t.Fatal("accepted invalid identity")
		}
		if strings.Contains(err.Error(), "PRIVATE-SENTINEL") {
			t.Fatal("leaked key")
		}
	}
	if _, err := Load(nil, nil); err == nil {
		t.Fatal("accepted no paths")
	}
	// Exercise the decrypted bound separately from the input-file bound.
	id := &encryptedIdentity{path: "oversized", contents: protect(t, strings.Repeat("#", privateKeySizeLimit+1), false), prompt: func(string) ([]byte, error) { return []byte("test-pass"), nil }}
	if err := id.unlock(); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("got %v", err)
	}
	if id.ids != nil {
		t.Fatal("cached failed unlock")
	}
}

func TestEncryptedNativeSkipsSSHStanzas(t *testing.T) {
	id := &encryptedIdentity{prompt: func(string) ([]byte, error) { t.Fatal("unexpected prompt"); return nil, nil }}
	if _, err := id.Unwrap([]*age.Stanza{{Type: "ssh-ed25519"}}); err != age.ErrIncorrectIdentity {
		t.Fatalf("got %v", err)
	}
}

func TestDefaultNativePaths(t *testing.T) {
	home := t.TempDir()
	want := []string{filepath.Join(home, ".config", "agenix", "keys.txt"), filepath.Join(home, ".config", "agenix", "keys.age"), filepath.Join(home, ".ssh", "id_rsa"), filepath.Join(home, ".ssh", "id_ed25519")}
	for _, path := range want {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("test"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	got := ExistingDefaultPaths(home)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got %v", got)
	}
}
