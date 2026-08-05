package editor

import (
	"context"
	"fmt"
	"io"
	"os/exec"
	"strings"

	"github.com/google/shlex"
)

// Resolve selects an interactive editor from the environment, falling back to
// nano when neither EDITOR nor VISUAL contains a command.
func Resolve(lookupEnv func(string) (string, bool)) (string, error) {
	for _, name := range []string{"EDITOR", "VISUAL"} {
		if value, ok := lookupEnv(name); ok && strings.TrimSpace(value) != "" {
			return value, nil
		}
	}
	if _, err := exec.LookPath("nano"); err == nil {
		return "nano", nil
	}
	return "", fmt.Errorf("no editor available: set EDITOR or VISUAL, or install nano")
}

func Run(ctx context.Context, command, path string, stdin io.Reader, stdout, stderr io.Writer) error {
	if strings.TrimSpace(command) == "" {
		return fmt.Errorf("editor command is empty")
	}
	args, err := shlex.Split(command)
	if err != nil {
		return fmt.Errorf("parse editor command: %w", err)
	}
	if len(args) == 0 {
		return fmt.Errorf("editor command is empty")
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
