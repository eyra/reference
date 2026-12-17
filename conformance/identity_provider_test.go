package conformance

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// spec §2: the identity provider's sign-in.

type Discovery struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	JWKSURI               string   `json:"jwks_uri"`
	AuthMethods           []string `json:"token_endpoint_auth_methods_supported"`
}

// The client authentication Next uses with this provider: client_secret_post when it
// supports it, else client_secret_basic (spec §2.1).
func (discovery Discovery) authMethod() string {
	if slices.Contains(discovery.AuthMethods, "client_secret_post") {
		return "client_secret_post"
	}
	return "client_secret_basic"
}

func basicAuthorization(id, secret string) map[string]string {
	credentials := url.QueryEscape(id) + ":" + url.QueryEscape(secret)
	return map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(credentials))}
}

// The provider's discovery document, raw and parsed, and its key set.
func discover(t *testing.T) (map[string]any, Discovery, KeySet) {
	t.Helper()
	response := get(t, config.IdentityProviderIssuer+"/.well-known/openid-configuration")
	if response.Status != http.StatusOK {
		t.Fatalf("discovery answered %d", response.Status)
	}
	var raw map[string]any
	var discovery Discovery
	mustUnmarshal(t, response.Body, &raw)
	mustUnmarshal(t, response.Body, &discovery)

	var keySet KeySet
	mustUnmarshal(t, get(t, discovery.JWKSURI).Body, &keySet)
	return raw, discovery, keySet
}

func mustUnmarshal(t *testing.T, data string, into any) {
	t.Helper()
	if err := json.Unmarshal([]byte(data), into); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, data)
	}
}

func newVerifier() string { return randomID() + randomID() }

func authorizeURL(discovery Discovery, verifier string, overrides map[string]string) string {
	challenge := sha256.Sum256([]byte(verifier))
	params := url.Values{
		"response_type":         {"code"},
		"client_id":             {config.ClientID},
		"redirect_uri":          {config.RedirectURI},
		"scope":                 {"openid email"},
		"state":                 {"state-1"},
		"nonce":                 {"nonce-1"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
	}
	for name, value := range overrides {
		params.Set(name, value)
	}
	return discovery.AuthorizationEndpoint + "?" + params.Encode()
}

// Signs member-1 in through the provider's page; returns the authorization code.
func authorizationCode(t *testing.T, discovery Discovery, verifier string) string {
	t.Helper()
	target := authorizeURL(discovery, verifier, nil)
	signedIn := driveSignIn(t, target, "member-1", "jan@example.org")
	if !signedIn.redirected() {
		t.Fatalf("sign-in answered %d:\n%s", signedIn.Status, signedIn.Body)
	}
	location := resolve(t, signedIn.Location, target)
	if !strings.HasPrefix(location, config.RedirectURI+"?") {
		t.Fatalf("redirected to %s, not the registered redirect URI", location)
	}
	query := queryOf(t, location)
	if query.Get("state") != "state-1" {
		t.Errorf("state %q, want state-1", query.Get("state"))
	}
	return query.Get("code")
}

type tokenRequest struct {
	code, verifier, secret, redirectURI string
	method                              string            // client_secret_post or client_secret_basic; default discovery's
	headers                             map[string]string // instead of any client authentication
}

func requestToken(t *testing.T, discovery Discovery, request tokenRequest) Response {
	t.Helper()
	form := url.Values{"grant_type": {"authorization_code"}, "code": {request.code}, "code_verifier": {request.verifier}}
	form.Set("redirect_uri", orDefault(request.redirectURI, config.RedirectURI))
	secret := orDefault(request.secret, config.ClientSecret)
	headers := request.headers
	switch {
	case headers != nil:
	case orDefault(request.method, discovery.authMethod()) == "client_secret_basic":
		headers = basicAuthorization(config.ClientID, secret)
	default:
		form.Set("client_id", config.ClientID)
		form.Set("client_secret", secret)
	}
	return postForm(t, discovery.TokenEndpoint, form, headers, "")
}

func orDefault(value, fallback string) string {
	if value != "" {
		return value
	}
	return fallback
}

// A refused authorization request: an error page, or back to the registered redirect URI
// with error and no code, never anywhere else (spec §2.1).
func assertAuthorizationRefused(t *testing.T, target string, registered bool) {
	t.Helper()
	response := get(t, target)
	if response.Status >= 400 && response.Status < 500 && response.Location == "" {
		return
	}
	if !registered || !response.redirected() {
		t.Errorf("answered %d with Location %q, want an error page", response.Status, response.Location)
		return
	}
	location := resolve(t, response.Location, target)
	query := queryOf(t, location)
	if !strings.HasPrefix(location, config.RedirectURI+"?") || query.Get("error") == "" || query.Has("code") {
		t.Errorf("redirected to %s, want the registered redirect URI with error and no code", location)
	}
}

func TestIdentityProvider(t *testing.T) {
	raw, discovery, keySet := discover(t)

	t.Run("spec §2.1 discovery has the fields the specification needs", func(t *testing.T) {
		assertShape(t, "openid-configuration.schema.json", raw)
		if discovery.Issuer != config.IdentityProviderIssuer {
			t.Errorf("issuer %q, want %q", discovery.Issuer, config.IdentityProviderIssuer)
		}
	})

	t.Run("spec §1.5 the provider publishes its signing keys at jwks_uri", func(t *testing.T) {
		assertShape(t, "jwks.schema.json", keySet)
	})

	t.Run("spec §2.1, §2.2 the sign-in gives Next an RS256 ID token with a kid, the member's sub and a verified email", func(t *testing.T) {
		verifier := newVerifier()
		response := requestToken(t, discovery, tokenRequest{code: authorizationCode(t, discovery, verifier), verifier: verifier})
		assertDocumented(t, "identity-provider", "POST", "/token", response.Status)
		if response.Status != http.StatusOK {
			t.Fatalf("token endpoint answered %d: %s", response.Status, response.Body)
		}

		var tokens map[string]any
		mustUnmarshal(t, response.Body, &tokens)
		assertShape(t, "token-response.schema.json", tokens)
		idToken, _ := tokens["id_token"].(string)
		if !verifyJWT(idToken, keySet) {
			t.Fatal("the ID token's signature doesn't verify with jwks_uri")
		}

		header, claims, err := decodeJWT(idToken)
		if err != nil {
			t.Fatal(err)
		}
		if header["alg"] != "RS256" {
			t.Errorf("signed %v, want RS256", header["alg"])
		}
		if kid, _ := header["kid"].(string); kid == "" {
			t.Error("no kid in the ID token's header")
		}
		assertShape(t, "id-token.schema.json", claims)
		want := map[string]any{
			"iss": discovery.Issuer, "sub": "member-1", "email": "jan@example.org",
			"email_verified": true, "nonce": "nonce-1",
		}
		for name, value := range want {
			if claims[name] != value {
				t.Errorf("%s is %v, want %v", name, claims[name], value)
			}
		}
		if !audienceIncludes(claims["aud"], config.ClientID) {
			t.Errorf("aud %v doesn't include %s", claims["aud"], config.ClientID)
		}
		now := float64(time.Now().Unix())
		iat, _ := claims["iat"].(float64)
		exp, _ := claims["exp"].(float64)
		if exp <= now || iat > now+30 || iat > exp {
			t.Errorf("iat %v and exp %v: expired, or issued in the future", claims["iat"], claims["exp"])
		}
	})

	t.Run("spec §2.1 the token endpoint accepts every client authentication discovery lists", func(t *testing.T) {
		for _, method := range []string{"client_secret_post", "client_secret_basic"} {
			if !slices.Contains(discovery.AuthMethods, method) {
				continue
			}
			verifier := newVerifier()
			response := requestToken(t, discovery, tokenRequest{code: authorizationCode(t, discovery, verifier), verifier: verifier, method: method})
			if response.Status != http.StatusOK {
				t.Errorf("%s: answered %d: %s", method, response.Status, response.Body)
			}
		}
	})

	t.Run("spec §2.1 the token endpoint refuses a wrong PKCE verifier", func(t *testing.T) {
		verifier := newVerifier()
		response := requestToken(t, discovery, tokenRequest{code: authorizationCode(t, discovery, verifier), verifier: newVerifier()})
		assertDocumented(t, "identity-provider", "POST", "/token", response.Status)
		if response.Status != http.StatusBadRequest {
			t.Errorf("answered %d, want 400", response.Status)
		}
	})

	t.Run("spec §2.1 the token endpoint refuses a wrong client secret and a malformed Basic header", func(t *testing.T) {
		verifier := newVerifier()
		wrong := requestToken(t, discovery, tokenRequest{code: authorizationCode(t, discovery, verifier), verifier: verifier, secret: "wrong"})
		// RFC 6749 §5.2: 401, or 400 with invalid_client when no Authorization header was sent
		postedWith400 := wrong.Status == http.StatusBadRequest && discovery.authMethod() == "client_secret_post" &&
			strings.Contains(wrong.Body, `"invalid_client"`)
		if wrong.Status != http.StatusUnauthorized && !postedWith400 {
			t.Errorf("wrong secret: answered %d, want 401 (or 400 invalid_client)", wrong.Status)
		}
		if !slices.Contains(discovery.AuthMethods, "client_secret_basic") {
			return
		}
		malformed := requestToken(t, discovery, tokenRequest{
			code: "x", verifier: verifier, headers: map[string]string{"Authorization": "Basic not*base64"},
		})
		// Unreadable, so not an authentication attempt: 400 or 401, never a token
		if malformed.Status != http.StatusUnauthorized && malformed.Status != http.StatusBadRequest {
			t.Errorf("malformed Basic header: answered %d, want 400 or 401", malformed.Status)
		}
	})

	t.Run("spec §2.1 an authorization code works once", func(t *testing.T) {
		verifier := newVerifier()
		code := authorizationCode(t, discovery, verifier)
		if first := requestToken(t, discovery, tokenRequest{code: code, verifier: verifier}); first.Status != http.StatusOK {
			t.Fatalf("first use: answered %d", first.Status)
		}
		if again := requestToken(t, discovery, tokenRequest{code: code, verifier: verifier}); again.Status != http.StatusBadRequest {
			t.Errorf("second use: answered %d, want 400", again.Status)
		}
	})

	t.Run("spec §2.1 an authorization code works once, also when exchanged concurrently", func(t *testing.T) {
		// A race shows up only some of the time: ten codes, each exchanged eight times at once
		for range 10 {
			verifier := newVerifier()
			statuses := exchangeConcurrently(t, discovery, authorizationCode(t, discovery, verifier), verifier, 8)
			if granted := slices.Index(statuses, http.StatusOK); granted == -1 || slices.Contains(statuses[granted+1:], http.StatusOK) {
				t.Fatalf("%d concurrent exchanges of one code answered %v, want exactly one 200", len(statuses), statuses)
			}
		}
	})

	t.Run("spec §2.1 an authorization code works only for its redirect URI", func(t *testing.T) {
		verifier := newVerifier()
		response := requestToken(t, discovery, tokenRequest{
			code: authorizationCode(t, discovery, verifier), verifier: verifier, redirectURI: config.RedirectURI + "/other",
		})
		if response.Status != http.StatusBadRequest {
			t.Errorf("answered %d, want 400", response.Status)
		}
	})

	t.Run("spec §2.1 the provider never redirects to an unregistered redirect URI or client", func(t *testing.T) {
		assertAuthorizationRefused(t, authorizeURL(discovery, newVerifier(), map[string]string{"redirect_uri": "https://evil.example/callback"}), false)
		assertAuthorizationRefused(t, authorizeURL(discovery, newVerifier(), map[string]string{"client_id": "someone-else"}), false)
	})

	t.Run("spec §2.1 the provider refuses an authorization request without PKCE S256", func(t *testing.T) {
		plain := authorizeURL(discovery, newVerifier(), map[string]string{"code_challenge_method": "plain"})
		assertAuthorizationRefused(t, plain, true)

		without, _ := url.Parse(authorizeURL(discovery, newVerifier(), nil))
		query := without.Query()
		query.Del("code_challenge")
		query.Del("code_challenge_method")
		without.RawQuery = query.Encode()
		assertAuthorizationRefused(t, without.String(), true)
	})
}

func audienceIncludes(aud any, clientID string) bool {
	switch aud := aud.(type) {
	case string:
		return aud == clientID
	case []any:
		return slices.Contains(aud, any(clientID))
	}
	return false
}

// Exchanges code n times at once; returns the statuses, 0 for a request that failed.
func exchangeConcurrently(t *testing.T, discovery Discovery, code, verifier string, n int) []int {
	t.Helper()
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {config.RedirectURI}}
	headers := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	if discovery.authMethod() == "client_secret_basic" {
		maps.Copy(headers, basicAuthorization(config.ClientID, config.ClientSecret))
	} else {
		form.Set("client_id", config.ClientID)
		form.Set("client_secret", config.ClientSecret)
	}

	// Prepared first and sent together, so the exchanges overlap as much as they can; raw
	// requests, as t.Fatal may not be called from these goroutines
	statuses := make([]int, n)
	start := make(chan struct{})
	var wait sync.WaitGroup
	for i := range statuses {
		request, err := http.NewRequest(http.MethodPost, discovery.TokenEndpoint, strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		for name, value := range headers {
			request.Header.Set(name, value)
		}
		wait.Go(func() {
			<-start
			if response, err := client.Do(request); err == nil {
				statuses[i] = response.StatusCode
				response.Body.Close()
			}
		})
	}
	close(start)
	wait.Wait()
	return statuses
}
