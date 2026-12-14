package auth

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"time"
)

// STUB (fail-first commit): the Sign in with Apple preset. Replaced by the
// implementation in the next commit.

const (
	AppleIssuer             = "https://appleid.apple.com"
	AppleClientSecretMaxTTL = 15777000 * time.Second
)

type AppleClientSecret struct {
	TeamID string
	KeyID  string
	TTL    time.Duration
	key    *ecdsa.PrivateKey
	now    func() time.Time
}

func NewAppleClientSecret(teamID, keyID string, privateKeyPEM []byte) (*AppleClientSecret, error) {
	return nil, errors.New("not implemented")
}

func (s *AppleClientSecret) Mint(clientID string) (string, error) {
	return "", errors.New("not implemented")
}

func (s *AppleClientSecret) ClientSecretFunc() func(ctx context.Context, clientID string) (string, error) {
	return nil
}

func AppleProvider(clientID, redirectURL string, secret *AppleClientSecret) OAuthProvider {
	return OAuthProvider{Name: "apple", ClientID: clientID, RedirectURL: redirectURL}
}

func (s *OAuthService) RevokeToken(ctx context.Context, providerName, clientID, token string) error {
	return errors.New("not implemented")
}

const maxNativeNameLength = 100
