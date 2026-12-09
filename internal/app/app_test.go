package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/lucianweber/agenix-portable/internal/ageio"
)

func TestVersionIdentifiesProjectWithoutConfiguration(t *testing.T) {
	for _, version := range []string{"0.4.2", "dev", "0.4.2-SNAPSHOT-0123456"} {
		t.Run(version, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Run(context.Background(), []string{"--version", "-c", "missing/agenix.toml"}, version, Runtime{
				Stdout: &stdout,
				Stderr: &stderr,
			})
			if code != 0 || stdout.String() != "agenix-portable "+version+"\n" || stderr.Len() != 0 {
				t.Fatalf("version: exit=%d, stdout=%q, stderr=%q", code, stdout.String(), stderr.String())
			}
		})
	}
}

func TestCreateDecryptAndNormalizeArmorFromConfiguration(t *testing.T) {
	directory := t.TempDir()
	publicKey, identityPath := writeSSHKeyPair(t, directory)
	configPath := filepath.Join(directory, "agenix.toml")
	secretPath := filepath.Join(directory, "secrets", "value.age")
	plaintext := "hello from agenix-portable\n"

	writeManifest(t, configPath, publicKey, "secrets/value.age", "")
	code, _, stderr := runNonInteractive(t, []string{"-e", secretPath, "-i", identityPath, "-c", configPath}, plaintext)
	if code != 0 {
		t.Fatalf("create failed: %s", stderr)
	}
	assertArmor(t, secretPath, false)
	assertDecrypts(t, configPath, secretPath, identityPath, plaintext)

	writeManifest(t, configPath, publicKey, "secrets/value.age", "armor = true")
	code, _, stderr = runNonInteractive(t, []string{"-e", secretPath, "-i", identityPath, "-c", configPath}, plaintext)
	if code != 0 {
		t.Fatalf("binary-to-armor edit failed: %s", stderr)
	}
	assertArmor(t, secretPath, true)
	assertDecrypts(t, configPath, secretPath, identityPath, plaintext)

	writeManifest(t, configPath, publicKey, "secrets/value.age", "")
	code, _, stderr = runNonInteractive(t, []string{"-e", secretPath, "-i", identityPath, "-c", configPath}, plaintext)
	if code != 0 {
		t.Fatalf("armor-to-default-binary edit failed: %s", stderr)
	}
	assertArmor(t, secretPath, false)
	assertDecrypts(t, configPath, secretPath, identityPath, plaintext)
}

func TestUnchangedMatchingEditSkipsReencryption(t *testing.T) {
	directory := t.TempDir()
	publicKey, identityPath := writeSSHKeyPair(t, directory)
	configPath := filepath.Join(directory, "agenix.toml")
	secretPath := filepath.Join(directory, "secrets", "secret.age")
	writeManifest(t, configPath, publicKey, "secrets/secret.age", "armor = false")

	code, _, stderr := runNonInteractive(t, []string{"-e", secretPath, "-i", identityPath, "-c", configPath}, "same")
	if code != 0 {
		t.Fatal(stderr)
	}
	before, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runNonInteractive(t, []string{"-e", secretPath, "-i", identityPath, "-c", configPath}, "same")
	if code != 0 {
		t.Fatal(stderr)
	}
	after, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("unchanged matching file was re-encrypted")
	}
	const want = "secret.age wasn't changed, skipping re-encryption.\n"
	if stderr != want {
		t.Fatalf("got unchanged warning %q, want %q", stderr, want)
	}
}

func TestRekeyAlwaysFollowsArmorSetting(t *testing.T) {
	directory := t.TempDir()
	publicKey, identityPath := writeSSHKeyPair(t, directory)
	configPath := filepath.Join(directory, "agenix.toml")
	secretPath := filepath.Join(directory, "secret.age")
	writeManifest(t, configPath, publicKey, "secret.age", "armor = true")
	code, _, stderr := runNonInteractive(t, []string{"-e", secretPath, "-i", identityPath, "-c", configPath}, "secret")
	if code != 0 {
		t.Fatal(stderr)
	}
	assertArmor(t, secretPath, true)

	writeManifest(t, configPath, publicKey, "secret.age", "armor = false")
	code, _, stderr = runNonInteractive(t, []string{"-r", "-i", identityPath, "-c", configPath}, "")
	if code != 0 {
		t.Fatal(stderr)
	}
	assertArmor(t, secretPath, false)
	assertDecrypts(t, configPath, secretPath, identityPath, "secret")
}

func TestEditorFailureLeavesCiphertextUntouched(t *testing.T) {
	directory := t.TempDir()
	publicKey, identityPath := writeSSHKeyPair(t, directory)
	configPath := filepath.Join(directory, "agenix.toml")
	secretPath := filepath.Join(directory, "secret.age")
	writeManifest(t, configPath, publicKey, "secret.age", "")
	code, _, stderr := runNonInteractive(t, []string{"-e", secretPath, "-i", identityPath, "-c", configPath}, "original")
	if code != 0 {
		t.Fatal(stderr)
	}
	before, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}

	runtime := testRuntime(strings.NewReader(""))
	runtime.IsStdinTerminal = func() bool { return true }
	runtime.LookupEnv = func(name string) (string, bool) {
		if name == "VISUAL" {
			return "failing-editor", true
		}
		return "", false
	}
	runtime.RunEditor = func(_ context.Context, command, _ string, _ io.Reader, _, _ io.Writer) error {
		if command != "failing-editor" {
			t.Fatalf("got editor command %q", command)
		}
		return fmt.Errorf("simulated editor failure")
	}
	code = Run(context.Background(), []string{"-e", secretPath, "-i", identityPath, "-c", configPath}, "test", runtime)
	if code == 0 {
		t.Fatal("expected editor failure")
	}
	after, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("ciphertext changed after editor failure")
	}
}

func TestConfigDiscovery(t *testing.T) {
	tests := []struct {
		name     string
		explicit string
		want     string
	}{
		{name: "explicit", explicit: "custom.toml", want: "custom.toml"},
		{name: "default", want: "./agenix.toml"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := discoverConfig(test.explicit); got != test.want {
				t.Fatalf("discoverConfig(%q) = %q, want %q", test.explicit, got, test.want)
			}
		})
	}
}

func TestDefaultEd25519Identity(t *testing.T) {
	home := t.TempDir()
	sshDirectory := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	publicKey, _ := writeSSHKeyPair(t, sshDirectory)
	configPath := filepath.Join(home, "agenix.toml")
	secretPath := filepath.Join(home, "secret.age")
	writeManifest(t, configPath, publicKey, "secret.age", "")

	createRuntime := testRuntime(strings.NewReader("default key"))
	createRuntime.UserHomeDir = func() (string, error) { return home, nil }
	if code := Run(context.Background(), []string{"-e", secretPath, "-c", configPath}, "test", createRuntime); code != 0 {
		t.Fatalf("create failed: %s", createRuntime.Stderr.(*bytes.Buffer).String())
	}

	decryptRuntime := testRuntime(strings.NewReader(""))
	decryptRuntime.UserHomeDir = func() (string, error) { return home, nil }
	if code := Run(context.Background(), []string{"-d", secretPath, "-c", configPath}, "test", decryptRuntime); code != 0 {
		t.Fatalf("decrypt failed: %s", decryptRuntime.Stderr.(*bytes.Buffer).String())
	}
	if got := decryptRuntime.Stdout.(*bytes.Buffer).String(); got != "default key" {
		t.Fatalf("decrypted %q", got)
	}
}

func runNonInteractive(t *testing.T, args []string, stdin string) (int, string, string) {
	t.Helper()
	runtime := testRuntime(strings.NewReader(stdin))
	code := Run(context.Background(), args, "test", runtime)
	return code, runtime.Stdout.(*bytes.Buffer).String(), runtime.Stderr.(*bytes.Buffer).String()
}

func testRuntime(stdin io.Reader) Runtime {
	return Runtime{
		Stdin:           stdin,
		Stdout:          &bytes.Buffer{},
		Stderr:          &bytes.Buffer{},
		IsStdinTerminal: func() bool { return false },
		LookupEnv:       func(string) (string, bool) { return "", false },
		UserHomeDir:     func() (string, error) { return "", nil },
		RunEditor: func(context.Context, string, string, io.Reader, io.Writer, io.Writer) error {
			return fmt.Errorf("editor should not run")
		},
		PromptSecret: func(string) ([]byte, error) { return nil, fmt.Errorf("unexpected prompt") },
	}
}

func writeSSHKeyPair(t *testing.T, directory string) (string, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPublic, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "test")
	if err != nil {
		t.Fatal(err)
	}
	identityPath := filepath.Join(directory, "id_ed25519")
	if err := os.WriteFile(identityPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPublic))), identityPath
}

func writeManifest(t *testing.T, path, publicKey, secretFile, armorLine string) {
	t.Helper()
	contents := fmt.Sprintf(`version = 1

[recipients]
test = %q

[secrets.value]
file = %q
recipients = ["test"]
%s
`, publicKey, secretFile, armorLine)
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
}

func assertArmor(t *testing.T, path string, wanted bool) {
	t.Helper()
	got, err := ageio.IsArmoredFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != wanted {
		t.Fatalf("armor=%t, want %t", got, wanted)
	}
}

func assertDecrypts(t *testing.T, configPath, secretPath, identityPath, wanted string) {
	t.Helper()
	code, stdout, stderr := runNonInteractive(t, []string{"-d", secretPath, "-i", identityPath, "-c", configPath}, "")
	if code != 0 {
		t.Fatalf("decrypt failed: %s", stderr)
	}
	if stdout != wanted {
		t.Fatalf("decrypted %q, want %q", stdout, wanted)
	}
}
