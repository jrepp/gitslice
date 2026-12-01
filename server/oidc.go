package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"gitslice.io/gitslice/internal/authctx"
	"gitslice.io/gitslice/internal/storage"
	"golang.org/x/oauth2"
)

const oidcSessionCookie = "__Host-gs_oidc"
const oidcFlowCookie = "__Host-gs_oidc_flow"

type oidcLogin struct {
	verifier *oidc.IDTokenVerifier
	client   oauth2.Config
	origin   string
}

func discoverOIDC(ctx context.Context, origin, issuer, clientID string) (*oidcLogin, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || origin != "https://"+u.Host {
		return nil, errors.New("OIDC requires an HTTPS origin in GITSLICE_WEB_BASE_URL")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	issuerURL, err := url.Parse(issuer)
	if err != nil || issuerURL.Scheme != "https" || issuerURL.Hostname() == "" || issuerURL.User != nil || issuerURL.RawQuery != "" || issuerURL.Fragment != "" || clientID == "" {
		return nil, errors.New("OIDC_ISSUER must be an HTTPS issuer URL and OIDC_CLIENT_ID must be set")
	}
	p, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, err
	}
	endpoint := p.Endpoint()
	endpoint.AuthStyle = oauth2.AuthStyleInParams
	return &oidcLogin{verifier: p.Verifier(&oidc.Config{ClientID: clientID, SupportedSigningAlgs: []string{oidc.RS256}}), origin: origin, client: oauth2.Config{
		ClientID: clientID, Endpoint: endpoint, RedirectURL: origin + "/auth/oidc/callback", Scopes: []string{"openid", "email", "profile"},
	}}, nil
}

func (d *oidcLogin) verify(ctx context.Context, raw string) (*oidc.IDToken, error) {
	token, err := d.verifier.Verify(ctx, raw)
	if err != nil {
		return nil, err
	}
	if token.Subject == "" || len(token.Audience) != 1 || token.Audience[0] != d.client.ClientID {
		return nil, errors.New("invalid OIDC subject or audience")
	}
	return token, nil
}

func (d *oidcLogin) principal(ctx context.Context, store storage.AuthStore, raw string) (*authctx.Principal, error) {
	token, err := d.verify(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid OIDC token", storage.ErrUnauthenticated)
	}
	var claims struct {
		Email    string `json:"email"`
		Verified bool   `json:"email_verified"`
	}
	if err := token.Claims(&claims); err != nil {
		return nil, storage.ErrUnauthenticated
	}
	var emails []string
	if claims.Verified && claims.Email != "" {
		emails = []string{claims.Email}
	} else {
		claims.Email = ""
	}
	id, err := store.EnsureExternalSubject(ctx, "oidc", token.Issuer+"#"+token.Subject, claims.Email)
	if err != nil {
		return nil, err
	}
	if err := store.SetVerifiedEmails(ctx, id, "oidc", emails); err != nil {
		return nil, err
	}
	return &authctx.Principal{SubjectID: id, SubjectKind: "user", ControllerSubjectID: id}, nil
}

func setOIDCCookie(w http.ResponseWriter, name, value string, seconds int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, MaxAge: seconds, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func (d *oidcLogin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	switch r.Method + " " + r.URL.Path {
	case "GET /auth/oidc/login":
		state, nonce, pkce := rand.Text(), rand.Text(), oauth2.GenerateVerifier()
		setOIDCCookie(w, oidcFlowCookie, strings.Join([]string{state, nonce, pkce}, "."), 300)
		http.Redirect(w, r, d.client.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(pkce)), http.StatusFound)
	case "GET /auth/oidc/callback":
		flow, err := r.Cookie(oidcFlowCookie)
		setOIDCCookie(w, oidcFlowCookie, "", -1)
		if err != nil {
			http.Error(w, "login expired", 400)
			return
		}
		parts := strings.Split(flow.Value, ".")
		q := r.URL.Query()
		if len(parts) != 3 || parts[0] == "" || parts[0] != q.Get("state") || q.Get("code") == "" {
			http.Error(w, "invalid login response", 400)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		result, err := d.client.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(parts[2]))
		if err != nil {
			http.Error(w, "code exchange failed", 401)
			return
		}
		raw, _ := result.Extra("id_token").(string)
		token, err := d.verify(ctx, raw)
		if err != nil || token.Nonce != parts[1] {
			http.Error(w, "invalid login token", 401)
			return
		}
		setOIDCCookie(w, oidcSessionCookie, raw, max(1, int(time.Until(token.Expiry).Seconds())))
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	case "POST /auth/oidc/session", "POST /auth/oidc/logout":
		if r.Header.Get("Origin") != d.origin || r.Header.Get("X-Gitslice-Session") != "1" {
			http.Error(w, "invalid session origin", 403)
			return
		}
		if r.URL.Path == "/auth/oidc/logout" {
			setOIDCCookie(w, oidcSessionCookie, "", -1)
			w.WriteHeader(204)
			return
		}
		c, err := r.Cookie(oidcSessionCookie)
		if err != nil {
			http.Error(w, "signed out", 401)
			return
		}
		token, err := d.verify(r.Context(), c.Value)
		if err != nil {
			http.Error(w, "session expired", 401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"token": c.Value, "userId": token.Subject, "expires": token.Expiry.Unix()})
	default:
		http.NotFound(w, r)
	}
}
