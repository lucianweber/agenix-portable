package cli

import (
	"errors"
	"fmt"
	"strings"
)

type Action int

const (
	ActionNone Action = iota
	ActionEdit
	ActionDecrypt
	ActionRekey
)

var ErrNoArguments = errors.New("no arguments")

type Options struct {
	Action     Action
	File       string
	Config     string
	Identities []string
	Verbose    bool
	Help       bool
	Version    bool
}

func Parse(args []string) (Options, error) {
	var options Options
	if len(args) == 0 {
		return options, ErrNoArguments
	}

	setAction := func(action Action, file string) error {
		if options.Action != ActionNone {
			return fmt.Errorf("exactly one of --edit, --decrypt, or --rekey may be used")
		}
		options.Action = action
		options.File = file
		return nil
	}

	for i := 0; i < len(args); i++ {
		arg := args[i]
		nextValue := func(flag string) (string, error) {
			if i+1 >= len(args) {
				return "", fmt.Errorf("%s requires a value", flag)
			}
			i++
			return args[i], nil
		}

		switch arg {
		case "-h", "--help":
			options.Help = true
		case "--version":
			options.Version = true
		case "-v", "--verbose":
			options.Verbose = true
		case "-r", "--rekey":
			if err := setAction(ActionRekey, ""); err != nil {
				return Options{}, err
			}
		case "-e", "--edit":
			value, err := nextValue(arg)
			if err != nil {
				return Options{}, err
			}
			if err := setAction(ActionEdit, value); err != nil {
				return Options{}, err
			}
		case "-d", "--decrypt":
			value, err := nextValue(arg)
			if err != nil {
				return Options{}, err
			}
			if err := setAction(ActionDecrypt, value); err != nil {
				return Options{}, err
			}
		case "-i", "--identity":
			value, err := nextValue(arg)
			if err != nil {
				return Options{}, err
			}
			options.Identities = append(options.Identities, value)
		case "-c", "--config":
			value, err := nextValue(arg)
			if err != nil {
				return Options{}, err
			}
			options.Config = value
		default:
			if strings.HasPrefix(arg, "--config=") {
				options.Config = strings.TrimPrefix(arg, "--config=")
				if options.Config == "" {
					return Options{}, fmt.Errorf("--config requires a value")
				}
				continue
			}
			if strings.HasPrefix(arg, "--identity=") {
				value := strings.TrimPrefix(arg, "--identity=")
				if value == "" {
					return Options{}, fmt.Errorf("--identity requires a value")
				}
				options.Identities = append(options.Identities, value)
				continue
			}
			return Options{}, fmt.Errorf("unknown argument %q", arg)
		}
	}

	if options.Help || options.Version {
		return options, nil
	}
	if options.Action == ActionNone {
		return Options{}, fmt.Errorf("one of --edit, --decrypt, or --rekey is required")
	}
	return options, nil
}

func Help(version string) string {
	return fmt.Sprintf(`agenix - edit and rekey age secret files

agenix -e FILE [-i PRIVATE_KEY ...] [-c CONFIG] [-v]
agenix -d FILE [-i PRIVATE_KEY ...] [-c CONFIG] [-v]
agenix -r      [-i PRIVATE_KEY ...] [-c CONFIG] [-v]

options:
  -h, --help                show help
  -e, --edit FILE           edit FILE using $EDITOR, $VISUAL, or nano
  -r, --rekey               re-encrypt all configured secrets
  -d, --decrypt FILE        decrypt FILE to standard output
  -i, --identity FILE       SSH private key to use when decrypting; repeatable
  -c, --config FILE         TOML configuration file
  -v, --verbose             verbose diagnostics
      --version             show version

CONFIG defaults to --config, $AGENIX_CONFIG, $RULES, then ./agenix.toml.
If standard input is not interactive, --edit reads plaintext from standard input.

agenix version: %s
`, version)
}
