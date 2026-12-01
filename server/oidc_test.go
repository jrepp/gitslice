package server

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/oauth2"
)

func TestOIDCBrowserFlow(t *testing.T) {
	const clientID = "test-client"
	const issuer = "https://issuer.example.org"
	const origin = "https://slice.example.org"
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	claims := jwt.MapClaims{"sub": "oidc-user", "iss": issuer, "aud": clientID, "exp": time.Now().Add(time.Hour).Unix()}
	var challenge string
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		digest := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(digest[:]) != challenge || r.FormValue("code") != "code" || r.FormValue("client_id") != clientID || r.FormValue("redirect_uri") != origin+"/auth/oidc/callback" {
			t.Error("invalid code exchange")
		}
		signed, err := jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(key)
		if err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "access", "token_type": "Bearer", "id_token": signed})
	}))
	defer endpoint.Close()
	d := oidcLogin{origin: origin, client: oauth2.Config{ClientID: clientID, RedirectURL: origin + "/auth/oidc/callback", Endpoint: oauth2.Endpoint{AuthURL: issuer + "/auth", TokenURL: endpoint.URL, AuthStyle: oauth2.AuthStyleInParams}},
		verifier: oidc.NewVerifier(issuer, &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}, &oidc.Config{ClientID: clientID})}
	start := httptest.NewRecorder()
	d.ServeHTTP(start, httptest.NewRequest("GET", origin+"/auth/oidc/login", nil))
	dest, err := url.Parse(start.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	q := dest.Query()
	challenge = q.Get("code_challenge")
	claims["nonce"] = q.Get("nonce")
	if q.Get("code_challenge_method") != "S256" || challenge == "" || q.Get("state") == "" || claims["nonce"] == "" {
		t.Fatal("incomplete authorization request")
	}
	callback := func(state string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", origin+"/auth/oidc/callback?code=code&state="+state, nil)
		r.AddCookie(start.Result().Cookies()[0])
		w := httptest.NewRecorder()
		d.ServeHTTP(w, r)
		return w
	}
	if callback("wrong").Code != 400 {
		t.Fatal("accepted invalid state")
	}
	ok := callback(q.Get("state"))
	if ok.Code != 303 {
		t.Fatalf("callback: %d %s", ok.Code, ok.Body.String())
	}
	session := ok.Result().Cookies()[1]
	if !session.HttpOnly || !session.Secure || session.Name != oidcSessionCookie {
		t.Fatal("invalid session cookie")
	}
	r := httptest.NewRequest("POST", origin+"/auth/oidc/session", nil)
	r.AddCookie(session)
	r.Header.Set("X-Gitslice-Session", "1")
	w := httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("accepted missing origin")
	}
	r.Header.Set("Origin", origin)
	w = httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "oidc-user") {
		t.Fatal("session read failed")
	}
	for k, v := range map[string]any{"aud": "gitea", "iss": "https://other.invalid", "exp": time.Now().Add(-time.Hour).Unix(), "nonce": "different"} {
		old := claims[k]
		claims[k] = v
		if callback(q.Get("state")).Code != 401 {
			t.Errorf("accepted invalid %s", k)
		}
		claims[k] = old
	}
}
