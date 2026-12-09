package app

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"filippo.io/age"
	"golang.org/x/term"

	"github.com/lucianweber/agenix-portable/internal/ageio"
	"github.com/lucianweber/agenix-portable/internal/cli"
	"github.com/lucianweber/agenix-portable/internal/config"
	"github.com/lucianweber/agenix-portable/internal/editor"
	"github.com/lucianweber/agenix-portable/internal/fileutil"
	identitypkg "github.com/lucianweber/agenix-portable/internal/identity"
	"github.com/lucianweber/agenix-portable/internal/recipient"
)

type Runtime struct {
	Stdin           io.Reader
	Stdout          io.Writer
	Stderr          io.Writer
	IsStdinTerminal func() bool
	LookupEnv       func(string) (string, bool)
	UserHomeDir     func() (string, error)
	RunEditor       func(context.Context, string, string, io.Reader, io.Writer, io.Writer) error
	PromptSecret    identitypkg.Prompt
}

func DefaultRuntime() Runtime {
	return Runtime{
		Stdin:           os.Stdin,
		Stdout:          os.Stdout,
		Stderr:          os.Stderr,
		IsStdinTerminal: func() bool { return term.IsTerminal(int(os.Stdin.Fd())) },
		LookupEnv:       os.LookupEnv,
		UserHomeDir:     os.UserHomeDir,
		RunEditor:       editor.Run,
		PromptSecret:    identitypkg.TerminalPrompt,
	}
}

func Run(ctx context.Context, args []string, version string, runtime Runtime) int {
	options, err := cli.Parse(args)
	if errors.Is(err, cli.ErrNoArguments) {
		_, _ = io.WriteString(runtime.Stdout, cli.Help(version))
		return 1
	}
	if err != nil {
		writeError(runtime.Stderr, err)
		return 1
	}
	if options.Help {
		_, _ = io.WriteString(runtime.Stdout, cli.Help(version))
		return 0
	}
	if options.Version {
		_, _ = fmt.Fprintf(runtime.Stdout, "agenix-portable %s\n", version)
		return 0
	}

	configPath := discoverConfig(options.Config)
	manifest, err := config.Load(configPath)
	if err != nil {
		writeError(runtime.Stderr, err)
		return 1
	}
	if options.Verbose {
		_, _ = fmt.Fprintf(runtime.Stderr, "using config %s\n", manifest.Path())
	}

	cache := &identityCache{
		paths:        options.Identities,
		runtime:      runtime,
		verbose:      options.Verbose,
		defaultPaths: len(options.Identities) == 0,
	}

	switch options.Action {
	case cli.ActionEdit:
		secret, lookupErr := manifest.LookupFile(options.File)
		if lookupErr != nil {
			err = lookupErr
		} else {
			err = editSecret(ctx, secret, cache, runtime, options.Verbose)
		}
	case cli.ActionDecrypt:
		secret, lookupErr := manifest.LookupFile(options.File)
		if lookupErr != nil {
			err = lookupErr
		} else {
			err = decryptSecret(ctx, secret, cache, runtime, options.Verbose)
		}
	case cli.ActionRekey:
		err = rekeySecrets(ctx, manifest.ResolvedSecrets(), cache, runtime, options.Verbose)
	default:
		err = fmt.Errorf("no action selected")
	}
	if err != nil {
		writeError(runtime.Stderr, err)
		return 1
	}
	return 0
}

func discoverConfig(explicit string) string {
	if explicit != "" {
		return explicit
	}
	return "./agenix.toml"
}

type identityCache struct {
	paths        []string
	identities   []age.Identity
	err          error
	loaded       bool
	runtime      Runtime
	verbose      bool
	defaultPaths bool
	warnedSSH    bool
}

func (c *identityCache) get() ([]age.Identity, error) {
	if c.loaded {
		return c.identities, c.err
	}
	c.loaded = true
	paths := append([]string(nil), c.paths...)
	if c.defaultPaths {
		home, err := c.runtime.UserHomeDir()
		if err != nil {
			c.err = fmt.Errorf("find home directory: %w", err)
			return nil, c.err
		}
		paths = identitypkg.ExistingDefaultPaths(home)
	}
	if c.verbose {
		for _, path := range paths {
			_, _ = fmt.Fprintf(c.runtime.Stderr, "loading identity %s\n", path)
		}
	}
	c.identities, c.err = identitypkg.Load(paths, c.runtime.PromptSecret)
	return c.identities, c.err
}

func (c *identityCache) warnSSH(keys []string) {
	if !c.warnedSSH && recipient.HasSSH(keys) {
		c.warnedSSH = true
		_, _ = fmt.Fprintln(c.runtime.Stderr, "warning: encrypting to SSH recipients is not post-quantum secure; migrate recipients to native PQ keys")
	}
}

func editSecret(ctx context.Context, secret *config.ResolvedSecret, cache *identityCache, runtime Runtime, verbose bool) error {
	info, err := os.Stat(secret.Path)
	exists := err == nil
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("inspect %s: %w", secret.Path, err)
	}
	if exists && !info.Mode().IsRegular() {
		return fmt.Errorf("encrypted file %s is not a regular file", secret.Path)
	}
	if verbose {
		_, _ = fmt.Fprintf(runtime.Stderr, "editing %s (armor=%t)\n", secret.Path, secret.Armor)
	}

	directory, cleartextPath, err := newCleartextFile(secret.Path)
	if err != nil {
		return err
	}
	defer os.RemoveAll(directory)

	var before [sha256.Size]byte
	var currentArmor bool
	if exists {
		currentArmor, err = ageio.IsArmoredFile(secret.Path)
		if err != nil {
			return fmt.Errorf("inspect armor for %s: %w", secret.Path, err)
		}
		identities, err := cache.get()
		if err != nil {
			return err
		}
		if err := decryptToFile(ctx, secret.Path, cleartextPath, identities); err != nil {
			return err
		}
		before, err = hashFile(cleartextPath)
		if err != nil {
			return err
		}
	}

	if runtime.IsStdinTerminal() {
		editorCommand, err := editor.Resolve(runtime.LookupEnv)
		if err != nil {
			return err
		}
		if err := runtime.RunEditor(ctx, editorCommand, cleartextPath, runtime.Stdin, runtime.Stdout, runtime.Stderr); err != nil {
			return err
		}
	} else {
		cleartext, err := os.OpenFile(cleartextPath, os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return fmt.Errorf("open cleartext temporary file: %w", err)
		}
		_, copyErr := io.Copy(cleartext, runtime.Stdin)
		closeErr := cleartext.Close()
		if copyErr != nil {
			return fmt.Errorf("read plaintext from standard input: %w", copyErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close cleartext temporary file: %w", closeErr)
		}
	}

	afterInfo, err := os.Stat(cleartextPath)
	if os.IsNotExist(err) {
		_, _ = fmt.Fprintf(runtime.Stderr, "%s wasn't created.\n", secret.Path)
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect edited cleartext: %w", err)
	}
	if !afterInfo.Mode().IsRegular() {
		return fmt.Errorf("edited cleartext is not a regular file")
	}
	after, err := hashFile(cleartextPath)
	if err != nil {
		return err
	}
	if exists && before == after && currentArmor == secret.Armor {
		_, _ = fmt.Fprintf(runtime.Stderr, "%s wasn't changed, skipping re-encryption.\n", filepath.Base(secret.Path))
		return nil
	}

	cleartext, err := os.Open(cleartextPath)
	if err != nil {
		return fmt.Errorf("open edited cleartext: %w", err)
	}
	defer cleartext.Close()
	cache.warnSSH(secret.PublicKeys)
	if err := fileutil.EncryptAtomic(ctx, secret.Path, cleartext, secret.PublicKeys, secret.Armor); err != nil {
		return fmt.Errorf("encrypt %s: %w", secret.Path, err)
	}
	return nil
}

func decryptSecret(ctx context.Context, secret *config.ResolvedSecret, cache *identityCache, runtime Runtime, verbose bool) error {
	if verbose {
		_, _ = fmt.Fprintf(runtime.Stderr, "decrypting %s\n", secret.Path)
	}
	identities, err := cache.get()
	if err != nil {
		return err
	}
	encrypted, err := os.Open(secret.Path)
	if err != nil {
		return fmt.Errorf("open encrypted file %s: %w", secret.Path, err)
	}
	defer encrypted.Close()
	if err := ageio.Decrypt(ctx, runtime.Stdout, encrypted, identities); err != nil {
		return fmt.Errorf("decrypt %s: %w", secret.Path, err)
	}
	return nil
}

func rekeySecrets(ctx context.Context, secrets []*config.ResolvedSecret, cache *identityCache, runtime Runtime, verbose bool) error {
	for _, secret := range secrets {
		info, err := os.Stat(secret.Path)
		if os.IsNotExist(err) {
			_, _ = fmt.Fprintf(runtime.Stderr, "skipping missing %s\n", secret.Path)
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect %s: %w", secret.Path, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("encrypted file %s is not a regular file", secret.Path)
		}
		_, _ = fmt.Fprintf(runtime.Stderr, "rekeying %s...\n", secret.Path)
		if verbose {
			_, _ = fmt.Fprintf(runtime.Stderr, "target armor=%t\n", secret.Armor)
		}

		identities, err := cache.get()
		if err != nil {
			return err
		}
		directory, cleartextPath, err := newCleartextFile(secret.Path)
		if err != nil {
			return err
		}
		if err := decryptToFile(ctx, secret.Path, cleartextPath, identities); err != nil {
			_ = os.RemoveAll(directory)
			return err
		}
		cleartext, err := os.Open(cleartextPath)
		if err != nil {
			_ = os.RemoveAll(directory)
			return fmt.Errorf("open cleartext temporary file: %w", err)
		}
		cache.warnSSH(secret.PublicKeys)
		encryptErr := fileutil.EncryptAtomic(ctx, secret.Path, cleartext, secret.PublicKeys, secret.Armor)
		closeErr := cleartext.Close()
		removeErr := os.RemoveAll(directory)
		if encryptErr != nil {
			return fmt.Errorf("rekey %s: %w", secret.Path, encryptErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close cleartext temporary file: %w", closeErr)
		}
		if removeErr != nil {
			return fmt.Errorf("remove cleartext temporary directory: %w", removeErr)
		}
	}
	return nil
}

func newCleartextFile(encryptedPath string) (string, string, error) {
	directory, err := os.MkdirTemp("", "agenix-cleartext-*")
	if err != nil {
		return "", "", fmt.Errorf("create cleartext temporary directory: %w", err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		_ = os.RemoveAll(directory)
		return "", "", fmt.Errorf("secure cleartext temporary directory: %w", err)
	}
	path := filepath.Join(directory, filepath.Base(encryptedPath))
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		_ = os.RemoveAll(directory)
		return "", "", fmt.Errorf("create cleartext temporary file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.RemoveAll(directory)
		return "", "", fmt.Errorf("close cleartext temporary file: %w", err)
	}
	return directory, path, nil
}

func decryptToFile(ctx context.Context, encryptedPath, cleartextPath string, identities []age.Identity) error {
	encrypted, err := os.Open(encryptedPath)
	if err != nil {
		return fmt.Errorf("open encrypted file %s: %w", encryptedPath, err)
	}
	defer encrypted.Close()
	cleartext, err := os.OpenFile(cleartextPath, os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("open cleartext temporary file: %w", err)
	}
	decryptErr := ageio.Decrypt(ctx, cleartext, encrypted, identities)
	closeErr := cleartext.Close()
	if decryptErr != nil {
		return fmt.Errorf("decrypt %s: %w", encryptedPath, decryptErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close cleartext temporary file: %w", closeErr)
	}
	return nil
}

func hashFile(path string) ([sha256.Size]byte, error) {
	contents, err := os.Open(path)
	if err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("open cleartext for comparison: %w", err)
	}
	defer contents.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, contents); err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("hash cleartext: %w", err)
	}
	var sum [sha256.Size]byte
	copy(sum[:], hash.Sum(nil))
	return sum, nil
}

func writeError(writer io.Writer, err error) {
	_, _ = fmt.Fprintf(writer, "agenix: error: %v\n", err)
}
