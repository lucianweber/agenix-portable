package identity

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"filippo.io/age/armor"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

const privateKeySizeLimit = 1 << 20

type Prompt func(label string) ([]byte, error)

func DefaultPaths(home string) []string {
	return []string{
		filepath.Join(home, ".config", "agenix", "keys.txt"),
		filepath.Join(home, ".config", "agenix", "keys.age"),
		filepath.Join(home, ".ssh", "id_rsa"),
		filepath.Join(home, ".ssh", "id_ed25519"),
	}
}

func ExistingDefaultPaths(home string) []string {
	var paths []string
	for _, path := range DefaultPaths(home) {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			paths = append(paths, path)
		}
	}
	return paths
}

func Load(paths []string, prompt Prompt) ([]age.Identity, error) {
	if len(paths) == 0 {
		return nil, fmt.Errorf("no identity found; use --identity or add ~/.config/agenix/keys.txt, ~/.config/agenix/keys.age, ~/.ssh/id_rsa, or ~/.ssh/id_ed25519")
	}

	identities := make([]age.Identity, 0, len(paths))
	for _, path := range paths {
		parsed, err := loadFile(path, prompt)
		if err != nil {
			return nil, err
		}
		identities = append(identities, parsed...)
	}
	return identities, nil
}

func loadFile(path string, prompt Prompt) ([]age.Identity, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open identity %q: %w", path, err)
	}
	contents, err := io.ReadAll(io.LimitReader(f, privateKeySizeLimit+1))
	closeErr := f.Close()
	if err != nil {
		return nil, fmt.Errorf("read identity %q: %w", path, err)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close identity %q: %w", path, closeErr)
	}
	if len(contents) > privateKeySizeLimit {
		return nil, fmt.Errorf("identity %q is too large", path)
	}

	trimmed := bytes.TrimSpace(contents)
	if bytes.HasPrefix(contents, []byte("age-encryption")) || bytes.HasPrefix(trimmed, []byte(armor.Header)) {
		return []age.Identity{&encryptedIdentity{path: path, contents: contents, prompt: prompt}}, nil
	}
	if !bytes.HasPrefix(trimmed, []byte("-----BEGIN")) {
		return parseNative(path, contents)
	}
	parsed, err := agessh.ParseIdentity(contents)
	var passphraseMissing *ssh.PassphraseMissingError
	if errors.As(err, &passphraseMissing) {
		publicKey := passphraseMissing.PublicKey
		if publicKey == nil {
			publicKey, err = readPublicKey(path + ".pub")
			if err != nil {
				return nil, err
			}
		}
		if prompt == nil {
			return nil, fmt.Errorf("SSH identity %q requires a passphrase", path)
		}
		encrypted, err := agessh.NewEncryptedSSHIdentity(publicKey, contents, func() ([]byte, error) {
			return prompt(fmt.Sprintf("Enter passphrase for %q: ", path))
		})
		if err != nil {
			return nil, fmt.Errorf("parse SSH identity %q: %w", path, err)
		}
		return []age.Identity{encrypted}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("parse SSH identity %q: %w", path, err)
	}
	return []age.Identity{parsed}, nil
}

func readPublicKey(path string) (ssh.PublicKey, error) {
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read public key %q for encrypted SSH identity: %w", path, err)
	}
	publicKey, _, _, _, err := ssh.ParseAuthorizedKey(contents)
	if err != nil {
		return nil, fmt.Errorf("parse public key %q: %w", path, err)
	}
	return publicKey, nil
}

// TerminalPrompt reads a passphrase from /dev/tty so standard input can carry
// secret plaintext. It falls back to a terminal stdin when /dev/tty is absent.
func TerminalPrompt(label string) ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err == nil {
		defer tty.Close()
		if _, err := fmt.Fprint(tty, label); err != nil {
			return nil, err
		}
		passphrase, err := term.ReadPassword(int(tty.Fd()))
		_, _ = fmt.Fprintln(tty)
		if err != nil {
			return nil, fmt.Errorf("read passphrase: %w", err)
		}
		return passphrase, nil
	}

	if term.IsTerminal(int(os.Stdin.Fd())) {
		if _, writeErr := fmt.Fprint(os.Stderr, label); writeErr != nil {
			return nil, writeErr
		}
		passphrase, readErr := term.ReadPassword(int(os.Stdin.Fd()))
		_, _ = fmt.Fprintln(os.Stderr)
		if readErr != nil {
			return nil, fmt.Errorf("read passphrase: %w", readErr)
		}
		return passphrase, nil
	}
	return nil, fmt.Errorf("open /dev/tty for passphrase prompt: %w", err)
}
