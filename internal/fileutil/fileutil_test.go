package fileutil

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
)

func TestEncryptionFailurePreservesCiphertext(t *testing.T) {
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"recipient", "cancellation"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "secret.age")
			before := []byte("existing ciphertext")
			if err := os.WriteFile(path, before, 0640); err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			keys := []string{"invalid"}
			if kind == "cancellation" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
				keys = []string{id.Recipient().String()}
			}
			if err := EncryptAtomic(ctx, path, strings.NewReader("plaintext"), keys, true); err == nil {
				t.Fatal("expected failure")
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Fatal("ciphertext changed")
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0640 {
				t.Fatal("permissions changed")
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 {
				t.Fatal("temporary ciphertext left behind")
			}
		})
	}
}
