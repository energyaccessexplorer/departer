package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

var (
	test_key_once sync.Once
	test_key      *rsa.PrivateKey
)

// auth_test_key signs test tokens and points auth_setup at its public half.
func auth_test_key(t *testing.T) *rsa.PrivateKey {
	t.Helper()

	test_key_once.Do(func() {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}

		test_key = key
	})

	der, err := x509.MarshalPKIXPublicKey(&test_key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	file := filepath.Join(t.TempDir(), "public.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0644); err != nil {
		t.Fatal(err)
	}

	if err := auth_setup(file); err != nil {
		t.Fatal(err)
	}

	return test_key
}

func b64(v any) string {
	var b []byte

	switch v := v.(type) {
	case []byte:
		b = v
	default:
		b, _ = json.Marshal(v)
	}

	return base64.RawURLEncoding.EncodeToString(b)
}

// token signs claims as the legacy auth service does (RS256, no kid) when kid
// is empty, and as Supabase Auth does when it is set.
func token(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()

	header := map[string]any{"alg": "RS256", "typ": "JWT"}
	if kid != "" {
		header["kid"] = kid
	}

	body := b64(header) + "." + b64(claims)

	digest := sha256.Sum256([]byte(body))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}

	return body + "." + b64(signature)
}

func check(token_ string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "/check", nil)
	if token_ != "" {
		r.Header.Set("Authorization", "Bearer "+token_)
	}

	w := httptest.NewRecorder()
	_check(w, r)

	return w
}

func TestCheckAcceptsSupabaseToken(t *testing.T) {
	key := auth_test_key(t)
	roles = arrayFlag{"root", "leader"}

	supabase := token(t, key, "eae-dev", map[string]any{
		"sub":        "0b6b4a6f-2e26-4afa-a38e-c641d2ee9957",
		"role":       "authenticated",
		"email":      "someone@example.org",
		"aud":        "authenticated",
		"iat":        1700000000,
		"exp":        1700003600,
		"session_id": "c4b5a1d0-0000-4000-8000-000000000000",
	})

	w := check(supabase)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status %d: a Supabase token carries no role in the allowed set, so it must be refused: %s", w.Code, w.Body)
	}

	roles = arrayFlag{"root", "authenticated"}

	w = check(supabase)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}

	var body map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}

	if body["user"] != "0b6b4a6f-2e26-4afa-a38e-c641d2ee9957" {
		t.Errorf("user %q, want the sub claim", body["user"])
	}
}

func TestCheckAcceptsLegacyToken(t *testing.T) {
	key := auth_test_key(t)
	roles = arrayFlag{"root", "leader"}

	legacy := token(t, key, "", map[string]any{
		"id":   "5c841971-573a-4d6c-b382-f85d41a6684f",
		"role": "leader",
		"iat":  1700000000,
		"exp":  1700086400,
	})

	w := check(legacy)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}

	var body map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}

	if body["user"] != "5c841971-573a-4d6c-b382-f85d41a6684f" || body["role"] != "leader" {
		t.Errorf("claims %v", body)
	}
}

func TestCheckRefusesUnknownRoles(t *testing.T) {
	key := auth_test_key(t)
	roles = arrayFlag{"root"}

	legacy := token(t, key, "", map[string]any{"id": "u", "role": "leader"})
	if w := check(legacy); w.Code != http.StatusForbidden {
		t.Errorf("status %d: a role outside the allowed set was accepted", w.Code)
	}

	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	foreign := token(t, other, "eae-dev", map[string]any{"sub": "u", "role": "root"})
	if w := check(foreign); w.Code != http.StatusForbidden {
		t.Errorf("status %d: a token signed by another key was accepted", w.Code)
	}

	if w := check(""); w.Code != http.StatusForbidden {
		t.Errorf("status %d: a request without a token was accepted", w.Code)
	}

	granted := token(t, key, "eae-dev", map[string]any{"sub": "u", "role": "authenticated", "app_metadata": map[string]any{"role": "root"}})
	if w := check(granted); w.Code != http.StatusOK {
		t.Errorf("status %d: an app_metadata role in the allowed set was refused", w.Code)
	}

	// user_metadata is writable by the token's own subject.
	selfgranted := token(t, key, "eae-dev", map[string]any{"sub": "u", "role": "authenticated", "user_metadata": map[string]any{"role": "root"}})
	if w := check(selfgranted); w.Code != http.StatusForbidden {
		t.Errorf("status %d: a user_metadata role was accepted", w.Code)
	}
}
