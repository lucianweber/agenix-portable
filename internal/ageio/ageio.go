package ageio

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"filippo.io/age/armor"
)

const armorHeader = "-----BEGIN AGE ENCRYPTED FILE-----"

func Encrypt(ctx context.Context, dst io.Writer, src io.Reader, publicKeys []string, armored bool) error {
	if len(publicKeys) == 0 {
		return fmt.Errorf("no recipients configured for this secret")
	}
	recipients := make([]age.Recipient, 0, len(publicKeys))
	for _, publicKey := range publicKeys {
		recipient, err := agessh.ParseRecipient(publicKey)
		if err != nil {
			return fmt.Errorf("Error while parsing recipients public SSH key: %w", err)
		}
		recipients = append(recipients, recipient)
	}

	output := dst
	var armorWriter io.WriteCloser
	if armored {
		armorWriter = armor.NewWriter(dst)
		output = armorWriter
	}

	encrypted, err := age.Encrypt(output, recipients...)
	if err != nil {
		return fmt.Errorf("initialize age encryption: %w", err)
	}
	if _, err := io.Copy(encrypted, &contextReader{ctx: ctx, reader: src}); err != nil {
		_ = encrypted.Close()
		if armorWriter != nil {
			_ = armorWriter.Close()
		}
		return fmt.Errorf("encrypt plaintext: %w", err)
	}
	if err := encrypted.Close(); err != nil {
		if armorWriter != nil {
			_ = armorWriter.Close()
		}
		return fmt.Errorf("finish age encryption: %w", err)
	}
	if armorWriter != nil {
		if err := armorWriter.Close(); err != nil {
			return fmt.Errorf("finish age armor: %w", err)
		}
	}
	return nil
}

func Decrypt(ctx context.Context, dst io.Writer, src io.Reader, identities []age.Identity) error {
	if len(identities) == 0 {
		return fmt.Errorf("no SSH identities available")
	}
	buffered := bufio.NewReader(src)
	input := io.Reader(buffered)
	if isArmoredReader(buffered) {
		input = armor.NewReader(buffered)
	}
	decrypted, err := age.Decrypt(input, identities...)
	if err != nil {
		return fmt.Errorf("decrypt age file: %w", err)
	}
	if _, err := io.Copy(dst, &contextReader{ctx: ctx, reader: decrypted}); err != nil {
		return fmt.Errorf("read decrypted plaintext: %w", err)
	}
	return nil
}

func IsArmoredFile(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	return isArmoredReader(bufio.NewReader(f)), nil
}

func isArmoredReader(reader *bufio.Reader) bool {
	prefix, _ := reader.Peek(4096)
	trimmed := strings.TrimLeftFunc(string(prefix), unicode.IsSpace)
	return strings.HasPrefix(trimmed, armorHeader)
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r *contextReader) Read(p []byte) (int, error) {
	select {
	case <-r.ctx.Done():
		return 0, r.ctx.Err()
	default:
		return r.reader.Read(p)
	}
}
