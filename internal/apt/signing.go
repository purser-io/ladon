package apt

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/openpgp"
	"golang.org/x/crypto/openpgp/armor"
	"golang.org/x/crypto/openpgp/clearsign"
	"golang.org/x/crypto/openpgp/packet"
)

// Signer holds the repository signing key.
type Signer struct {
	entity *openpgp.Entity
	public string // armored public key
}

// LoadOrCreateSigner reads dir/signing.key or generates a new RSA key.
func LoadOrCreateSigner(dir, name, email string) (*Signer, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "signing.key")
	cfg := &packet.Config{DefaultHash: crypto.SHA256, RSABits: 3072}
	var entity *openpgp.Entity
	if data, err := os.ReadFile(path); err == nil {
		block, err := armor.Decode(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("decode signing key: %w", err)
		}
		entity, err = openpgp.ReadEntity(packet.NewReader(block.Body))
		if err != nil {
			return nil, fmt.Errorf("read signing key: %w", err)
		}
	} else if os.IsNotExist(err) {
		entity, err = openpgp.NewEntity(name, "APT repository signing key", email, cfg)
		if err != nil {
			return nil, err
		}
		// Self-signatures must be (re)computed with the configured hash.
		for _, id := range entity.Identities {
			if err := id.SelfSignature.SignUserId(id.UserId.Id, entity.PrimaryKey, entity.PrivateKey, cfg); err != nil {
				return nil, err
			}
		}
		var buf bytes.Buffer
		w, err := armor.Encode(&buf, openpgp.PrivateKeyType, nil)
		if err != nil {
			return nil, err
		}
		if err := entity.SerializePrivate(w, cfg); err != nil {
			return nil, err
		}
		w.Close()
		if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
			return nil, err
		}
	} else {
		return nil, err
	}
	if entity.PrivateKey == nil || entity.PrivateKey.Encrypted {
		return nil, errors.New("signing key is missing or encrypted")
	}
	var pub bytes.Buffer
	w, err := armor.Encode(&pub, openpgp.PublicKeyType, nil)
	if err != nil {
		return nil, err
	}
	if err := entity.Serialize(w); err != nil {
		return nil, err
	}
	w.Close()
	return &Signer{entity: entity, public: pub.String() + "\n"}, nil
}

// PublicKey returns the armored public key.
func (s *Signer) PublicKey() string { return s.public }

// Fingerprint returns the key fingerprint as uppercase hex.
func (s *Signer) Fingerprint() string {
	return fmt.Sprintf("%X", s.entity.PrimaryKey.Fingerprint)
}

// ClearSign produces an InRelease document.
func (s *Signer) ClearSign(release []byte) ([]byte, error) {
	var buf bytes.Buffer
	w, err := clearsign.Encode(&buf, s.entity.PrivateKey, &packet.Config{DefaultHash: crypto.SHA256})
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(release); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DetachSign produces a Release.gpg armored signature.
func (s *Signer) DetachSign(release []byte) ([]byte, error) {
	var buf bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&buf, s.entity, bytes.NewReader(release), &packet.Config{DefaultHash: crypto.SHA256}); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
