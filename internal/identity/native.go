package identity

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"filippo.io/age"
	"filippo.io/age/armor"
)

func parseNative(path string, contents []byte) ([]age.Identity, error) {
	ids, err := age.ParseIdentities(bytes.NewReader(contents))
	if err != nil {
		return nil, fmt.Errorf("parse native identity %q: invalid identity file", path)
	}
	for _, id := range ids {
		if _, ok := id.(*age.HybridIdentity); !ok {
			return nil, fmt.Errorf("native identity %q: only PQ identities are supported; legacy X25519 identities are unsupported", path)
		}
	}
	return ids, nil
}

// encryptedIdentity unlocks a passphrase-protected native identity file on demand.
// A command owns and reuses this instance sequentially across its secrets.
type encryptedIdentity struct {
	path     string
	contents []byte
	prompt   Prompt
	ids      []age.Identity
}

func (i *encryptedIdentity) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	hasPQ := false
	for _, s := range stanzas {
		if s.Type == "mlkem768x25519" {
			hasPQ = true
		}
	}
	if !hasPQ {
		return nil, age.ErrIncorrectIdentity
	}
	if i.ids == nil {
		if err := i.unlock(); err != nil {
			return nil, fmt.Errorf("unlock native identity %q: %w", i.path, err)
		}
	}
	for _, id := range i.ids {
		key, err := id.Unwrap(stanzas)
		if errors.Is(err, age.ErrIncorrectIdentity) {
			continue
		}
		return key, err
	}
	return nil, age.ErrIncorrectIdentity
}

func (i *encryptedIdentity) unlock() error {
	var input io.Reader = bytes.NewReader(i.contents)
	if bytes.HasPrefix(bytes.TrimSpace(i.contents), []byte(armor.Header)) {
		input = armor.NewReader(input)
	}
	plaintext, err := age.Decrypt(input, &passphraseIdentity{path: i.path, prompt: i.prompt})
	if err != nil {
		var noMatch *age.NoIdentityMatchError
		if errors.As(err, &noMatch) {
			return fmt.Errorf("identity container must be encrypted with a passphrase")
		}
		return err
	}
	contents, err := io.ReadAll(io.LimitReader(plaintext, privateKeySizeLimit+1))
	if err != nil {
		return fmt.Errorf("authenticate identity contents: %w", err)
	}
	if len(contents) > privateKeySizeLimit {
		return fmt.Errorf("decrypted identity is too large")
	}
	ids, err := parseNative(i.path, contents)
	if err != nil {
		return err
	}
	i.ids = ids
	i.contents = nil
	return nil
}

type passphraseIdentity struct {
	path   string
	prompt Prompt
}

func (i *passphraseIdentity) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	if len(stanzas) != 1 || stanzas[0].Type != "scrypt" {
		return nil, age.ErrIncorrectIdentity
	}
	if i.prompt == nil {
		return nil, fmt.Errorf("identity requires a passphrase; no prompt available")
	}
	pass, err := i.prompt(fmt.Sprintf("Enter passphrase for identity file %q: ", i.path))
	if err != nil {
		return nil, fmt.Errorf("read passphrase: %w", err)
	}
	id, err := age.NewScryptIdentity(string(pass))
	if err != nil {
		return nil, err
	}
	key, err := id.Unwrap(stanzas)
	if errors.Is(err, age.ErrIncorrectIdentity) {
		return nil, fmt.Errorf("incorrect passphrase")
	}
	return key, err
}
