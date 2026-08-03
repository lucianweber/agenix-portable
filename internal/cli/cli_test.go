package cli

import (
	"errors"
	"reflect"
	"testing"
)

func TestParseEditWithInterspersedOptions(t *testing.T) {
	options, err := Parse([]string{"-i", "first", "--edit", "secret.age", "-v", "--identity=second", "-c", "rules.toml"})
	if err != nil {
		t.Fatal(err)
	}
	if options.Action != ActionEdit || options.File != "secret.age" || options.Config != "rules.toml" || !options.Verbose {
		t.Fatalf("unexpected options: %#v", options)
	}
	if !reflect.DeepEqual(options.Identities, []string{"first", "second"}) {
		t.Fatalf("unexpected identities: %#v", options.Identities)
	}
}

func TestParseRejectsConflictingActions(t *testing.T) {
	if _, err := Parse([]string{"-r", "-d", "secret.age"}); err == nil {
		t.Fatal("expected conflicting action error")
	}
}

func TestParseNoArguments(t *testing.T) {
	_, err := Parse(nil)
	if !errors.Is(err, ErrNoArguments) {
		t.Fatalf("expected ErrNoArguments, got %v", err)
	}
}

func TestParseHelpWithoutAction(t *testing.T) {
	options, err := Parse([]string{"--help"})
	if err != nil || !options.Help {
		t.Fatalf("unexpected result: %#v, %v", options, err)
	}
}
