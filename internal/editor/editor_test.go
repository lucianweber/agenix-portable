package editor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveConfiguredEditorPrecedence(t *testing.T) {
	tests := []struct {
		name   string
		values map[string]string
		want   string
	}{
		{
			name:   "EDITOR before VISUAL",
			values: map[string]string{"EDITOR": "code --wait", "VISUAL": "nvim"},
			want:   "code --wait",
		},
		{
			name:   "VISUAL when EDITOR is unset",
			values: map[string]string{"VISUAL": "nvim"},
			want:   "nvim",
		},
		{
			name:   "VISUAL when EDITOR is empty",
			values: map[string]string{"EDITOR": "  ", "VISUAL": "nano"},
			want:   "nano",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := Resolve(func(name string) (string, bool) {
				value, ok := test.values[name]
				return value, ok
			})
			if err != nil {
				t.Fatal(err)
			}
			if got != test.want {
				t.Fatalf("got %q, want %q", got, test.want)
			}
		})
	}
}

func TestResolveFallsBackToNano(t *testing.T) {
	directory := t.TempDir()
	nanoPath := filepath.Join(directory, "nano")
	if err := os.WriteFile(nanoPath, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", directory)

	got, err := Resolve(func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	if got != "nano" {
		t.Fatalf("got %q, want nano", got)
	}
}

func TestResolveFailsWithoutConfiguredOrFallbackEditor(t *testing.T) {
	t.Setenv("PATH", t.TempDir())

	_, err := Resolve(func(string) (string, bool) { return "", false })
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "set EDITOR or VISUAL, or install nano") {
		t.Fatalf("unexpected error: %v", err)
	}
}
