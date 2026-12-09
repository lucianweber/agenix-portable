package fileutil

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/lucianweber/agenix-portable/internal/ageio"
)

func EncryptAtomic(ctx context.Context, target string, plaintext io.Reader, publicKeys []string, armor bool) error {
	directory := filepath.Dir(target)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return fmt.Errorf("create secret directory %q: %w", directory, err)
	}

	mode := os.FileMode(0o600)
	if info, err := os.Stat(target); err == nil {
		mode = info.Mode().Perm()
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect encrypted file %q: %w", target, err)
	}

	temporary, err := os.CreateTemp(directory, "."+filepath.Base(target)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create encrypted temporary file: %w", err)
	}
	temporaryPath := temporary.Name()
	committed := false
	defer func() {
		_ = temporary.Close()
		if !committed {
			_ = os.Remove(temporaryPath)
		}
	}()

	if err := temporary.Chmod(mode); err != nil {
		return fmt.Errorf("set encrypted file permissions: %w", err)
	}
	if err := ageio.Encrypt(ctx, temporary, plaintext, publicKeys, armor); err != nil {
		return err
	}
	if err := temporary.Sync(); err != nil {
		return fmt.Errorf("sync encrypted file: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close encrypted file: %w", err)
	}
	if err := os.Rename(temporaryPath, target); err != nil {
		return fmt.Errorf("replace encrypted file %q: %w", target, err)
	}
	committed = true
	return nil
}
