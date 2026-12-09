// Package recipient parses the key types supported by agenix.
package recipient

import (
	"fmt"
	"strings"

	"filippo.io/age"
	"filippo.io/age/agessh"
)

// Parse accepts a native PQ or supported SSH public key.
func Parse(key string) (age.Recipient, error) {
	key = strings.TrimSpace(key)
	switch {
	case strings.HasPrefix(key, "age1pq1"):
		r, err := age.ParseHybridRecipient(key)
		if err != nil {
			return nil, fmt.Errorf("invalid native PQ recipient")
		}
		return r, nil
	case strings.HasPrefix(key, "ssh-ed25519 "), strings.HasPrefix(key, "ssh-rsa "):
		r, err := agessh.ParseRecipient(key)
		if err != nil {
			return nil, fmt.Errorf("invalid SSH recipient")
		}
		return r, nil
	default:
		return nil, fmt.Errorf("unsupported recipient; expected native PQ, SSH Ed25519, or SSH RSA public key")
	}
}

// ParseSet validates that keys can be used together for one secret.
func ParseSet(keys []string) ([]age.Recipient, error) {
	if len(keys) == 0 {
		return nil, fmt.Errorf("no recipients configured for this secret")
	}
	var recipients []age.Recipient
	var pq, ssh bool
	for i, key := range keys {
		r, err := Parse(key)
		if err != nil {
			return nil, fmt.Errorf("recipient %d: %w", i+1, err)
		}
		if _, ok := r.(*age.HybridRecipient); ok {
			pq = true
		} else {
			ssh = true
		}
		recipients = append(recipients, r)
	}
	if pq && ssh {
		return nil, fmt.Errorf("cannot mix PQ and SSH recipients for one secret; migrate every recipient of this secret to PQ")
	}
	if len(recipients) > 1024 {
		return nil, fmt.Errorf("too many recipients (maximum 1024)")
	}
	return recipients, nil
}

// HasSSH reports whether a validated recipient set uses SSH keys.
func HasSSH(keys []string) bool {
	for _, key := range keys {
		if strings.HasPrefix(strings.TrimSpace(key), "ssh-") {
			return true
		}
	}
	return false
}
