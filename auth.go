package main

// Request tokens are RS256 JWTs signed with the key whose public half -pubkey
// names. Handlers verify them here rather than through srv's role gate, so
// that both issuers' claim shapes are read: the legacy auth service puts the
// user and the role in "id" and "role", Supabase Auth in "sub" and a "role"
// that names a Postgres role, with the application role, if any, in
// app_metadata (set through its admin API, never by the token's subject).

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"strings"

	"github.com/cristalhq/jwt/v5"
)

type claims struct {
	ID    string `json:"id"`
	Sub   string `json:"sub"`
	Role  string `json:"role"`
	Email string `json:"email"`

	AppMetadata struct {
		Role string `json:"role"`
	} `json:"app_metadata"`
}

// user is the token's user id, whatever its issuer calls it.
func (c claims) user() string {
	if c.Sub != "" {
		return c.Sub
	}

	return c.ID
}

// roles are the roles the token grants in EAE, most specific first.
func (c claims) roles() []string {
	roles := []string{}

	for _, r := range []string{c.AppMetadata.Role, c.Role} {
		if r != "" {
			roles = append(roles, r)
		}
	}

	return roles
}

func (c claims) permits(allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}

	for _, a := range allowed {
		if a == "*" {
			return true
		}

		for _, r := range c.roles() {
			if r == a {
				return true
			}
		}
	}

	return false
}

var auth_verifier *jwt.RSAlg

// auth_setup reads the public key tokens are verified against. No file means
// nothing is verified, which is what srv does with an empty -pubkey.
func auth_setup(file string) error {
	if file == "" {
		return nil
	}

	content, err := os.ReadFile(file)
	if err != nil {
		return err
	}

	block, _ := pem.Decode(content)
	if block == nil {
		return errors.New("auth_setup: " + file + " holds no PEM block")
	}

	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return err
	}

	rsaKey, ok := key.(*rsa.PublicKey)
	if !ok {
		return errors.New("auth_setup: " + file + " is not an RSA public key")
	}

	auth_verifier, err = jwt.NewVerifierRS(jwt.RS256, rsaKey)
	return err
}

// auth_check verifies the request's bearer token and returns its claims.
// Roles are ignored when none are expected.
func auth_check(r *http.Request, allowed []string) (claims, error) {
	var c claims

	// No public key configured: auth is off.
	if auth_verifier == nil {
		return c, nil
	}

	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if token == "" {
		return c, errors.New("No Authorization header")
	}

	if err := jwt.ParseClaims([]byte(token), auth_verifier, &c); err != nil {
		return claims{}, errors.New("Invalid token: " + err.Error())
	}

	if !c.permits(allowed) {
		return claims{}, errors.New("Not allowed")
	}

	return c, nil
}
