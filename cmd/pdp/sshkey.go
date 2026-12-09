package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"
)

// loadSSHHostKey reads the key PDP presents to SSH callers. A missing file is
// created, so that a deployment needs no key to start, and the public key is
// logged for a caller that wants to pin it. A key that other users can read is
// refused, as a state file is.
func loadSSHHostKey(path string, logger *log.Logger) (ssh.Signer, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		if data, err = createSSHHostKey(path); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, errors.New("cannot read the SSH host key")
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("the SSH host key must not be readable by group or others")
	}
	signer, err := ssh.ParsePrivateKey(data)
	if err != nil {
		return nil, errors.New("the SSH host key is not a private key")
	}
	if logger != nil {
		line, _ := json.Marshal(struct {
			Event     string `json:"event"`
			PublicKey string `json:"public_key"`
		}{"ssh_host_key", string(ssh.MarshalAuthorizedKey(signer.PublicKey()))})
		logger.Print(string(line))
	}
	return signer, nil
}

func createSSHHostKey(path string) ([]byte, error) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, errors.New("cannot generate an SSH host key")
	}
	block, err := ssh.MarshalPrivateKey(private, "pdp")
	if err != nil {
		return nil, errors.New("cannot encode the SSH host key")
	}
	data := pem.EncodeToMemory(block)
	if err = os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, errors.New("cannot create the SSH host key directory")
	}
	// O_EXCL, so that two daemons never write two different keys.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, errors.New("cannot create the SSH host key")
	}
	if _, err = f.Write(data); err != nil || f.Close() != nil {
		os.Remove(path)
		return nil, errors.New("cannot write the SSH host key")
	}
	return data, nil
}
