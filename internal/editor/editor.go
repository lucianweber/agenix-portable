package editor

import (
	"context"
	"fmt"
	"io"
	"os/exec"
	"strings"

	"github.com/google/shlex"
)

func Run(ctx context.Context, command, path string, stdin io.Reader, stdout, stderr io.Writer) error {
	if strings.TrimSpace(command) == "" {
		return fmt.Errorf("EDITOR is not set")
	}
	args, err := shlex.Split(command)
	if err != nil {
		return fmt.Errorf("parse EDITOR: %w", err)
	}
	if len(args) == 0 {
		return fmt.Errorf("EDITOR is empty")
	}
	args = append(args, path)
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("editor failed: %w", err)
	}
	return nil
}
