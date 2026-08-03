package ageio

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"golang.org/x/crypto/ssh"
)

func TestEncryptDecryptSSHInBothArmorModes(t *testing.T) {
	publicKey, identity := testSSHIdentity(t)
	plaintext := append([]byte("hello\x00world\n"), bytes.Repeat([]byte{0xff}, 256)...)

	for _, armored := range []bool{false, true} {
		t.Run(map[bool]string{false: "binary", true: "armored"}[armored], func(t *testing.T) {
			var encrypted bytes.Buffer
			if err := Encrypt(context.Background(), &encrypted, bytes.NewReader(plaintext), []string{publicKey}, armored); err != nil {
				t.Fatal(err)
			}
			if got := strings.HasPrefix(encrypted.String(), armorHeader); got != armored {
				t.Fatalf("armor header present=%t, want %t", got, armored)
			}

			var decrypted bytes.Buffer
			if err := Decrypt(context.Background(), &decrypted, bytes.NewReader(encrypted.Bytes()), []age.Identity{identity}); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(decrypted.Bytes(), plaintext) {
				t.Fatal("decrypted plaintext differs")
			}
		})
	}
}

func TestEncryptDecryptRSA(t *testing.T) {
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	sshPublic, err := ssh.NewPublicKey(&private.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "test-rsa")
	if err != nil {
		t.Fatal(err)
	}
	identity, err := agessh.ParseIdentity(pem.EncodeToMemory(block))
	if err != nil {
		t.Fatal(err)
	}
	publicKey := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPublic)))

	var encrypted bytes.Buffer
	if err := Encrypt(context.Background(), &encrypted, strings.NewReader("rsa secret"), []string{publicKey}, false); err != nil {
		t.Fatal(err)
	}
	var decrypted bytes.Buffer
	if err := Decrypt(context.Background(), &decrypted, bytes.NewReader(encrypted.Bytes()), []age.Identity{identity}); err != nil {
		t.Fatal(err)
	}
	if decrypted.String() != "rsa secret" {
		t.Fatalf("decrypted %q", decrypted.String())
	}
}

func testSSHIdentity(t *testing.T) (string, age.Identity) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPublic, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "test")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := agessh.ParseIdentity(pem.EncodeToMemory(block))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPublic))), parsed
}
