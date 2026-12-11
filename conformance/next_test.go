package conformance

import (
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// Next's side, as far as a backend sees it: Next's issuer with its key set (spec §1.5), its
// launch tokens (spec §3.2) and its result webhook (spec §4.4). One per test run, at
// NEXT_URL; the backends under test are configured with this issuer.

const (
	launchTyp = "questionnaire-launch+jwt"
	resultTyp = "questionnaire-result+jwt"
)

// Next's keys stay the same from run to run: a backend still running from an earlier run
// keeps Next's key set for up to 5 minutes and refetches it for an unknown kid only once a
// minute (spec §1.5), so new keys on every run would fail a quick rerun.
const keysFile = ".next-keys.json"

type Webhook struct {
	At          time.Time
	ContentType string
	Token       string
	Header      map[string]any
	Claims      map[string]any
	Answered    int
}

type FakeNext struct {
	Issuer string
	Keys   map[string]*Key // by alg

	mu            sync.Mutex
	rotated       *Key // a key added during the run (spec §1.5's rotation)
	keySetFetches int
	lastFetch     time.Time
	webhooks      []Webhook
	answers       map[string][]int // webhook answers still to give, by launch ID
	server        *http.Server
}

func startNext() (*FakeNext, error) {
	keys, err := loadKeys()
	if err != nil {
		return nil, err
	}
	next := &FakeNext{Issuer: config.NextURL, Keys: keys, answers: map[string][]int{}}

	attackerKey = generateKey("ES256")
	listener, err := net.Listen("tcp", config.NextListen)
	if err != nil {
		return nil, err
	}
	next.server = &http.Server{Handler: next}
	go next.server.Serve(listener)
	return next, nil
}

func (next *FakeNext) stop() { next.server.Close() }

func loadKeys() (map[string]*Key, error) {
	type saved struct {
		Alg, Kid string
		PKCS8    []byte
	}
	var keys []saved
	if data, err := os.ReadFile(keysFile); err == nil {
		if err := json.Unmarshal(data, &keys); err != nil {
			return nil, err
		}
	} else {
		for _, alg := range []string{"ES256", "RS256"} {
			key := generateKey(alg)
			keys = append(keys, saved{alg, key.Kid, key.marshal()})
		}
		data, _ := json.Marshal(keys)
		if err := os.WriteFile(keysFile, data, 0o600); err != nil {
			return nil, err
		}
	}

	byAlg := map[string]*Key{}
	for _, key := range keys {
		parsed, err := parseKey(key.Alg, key.Kid, key.PKCS8)
		if err != nil {
			return nil, err
		}
		byAlg[key.Alg] = parsed
	}
	return byAlg, nil
}

func (next *FakeNext) keySet() KeySet {
	next.mu.Lock()
	defer next.mu.Unlock()
	keys := []map[string]any{next.Keys["ES256"].PublicJWK(), next.Keys["RS256"].PublicJWK()}
	if next.rotated != nil {
		keys = append(keys, next.rotated.PublicJWK())
	}
	return KeySet{Keys: keys}
}

// Publishes a new key next to the others, as Next does when it rotates, and returns it.
func (next *FakeNext) rotate() *Key {
	key := generateKey("ES256")
	next.mu.Lock()
	defer next.mu.Unlock()
	next.rotated = key
	return key
}

// When a backend last fetched Next's key set.
func (next *FakeNext) lastKeySetFetch() time.Time {
	next.mu.Lock()
	defer next.mu.Unlock()
	return next.lastFetch
}

// An attacker's key, and where the fake Next serves it as a key set (for jku) and as a
// certificate (for x5u): what a host that takes keys from a token's header would fetch.
var attackerKey *Key

const (
	attackerKeySetPath      = "/attacker/jwks.json"
	attackerCertificatePath = "/attacker/certificate.pem"
)

// How often a backend fetched Next's key set so far.
func (next *FakeNext) fetches() int {
	next.mu.Lock()
	defer next.mu.Unlock()
	return next.keySetFetches
}

// Answers the webhook posts for launchID with these statuses in turn, then 204.
func (next *FakeNext) answerWebhooks(launchID string, statuses ...int) {
	next.mu.Lock()
	defer next.mu.Unlock()
	next.answers[launchID] = statuses
}

// The webhook posts for one launch.
func (next *FakeNext) webhooksFor(launchID string) []Webhook {
	next.mu.Lock()
	defer next.mu.Unlock()
	var posts []Webhook
	for _, post := range next.webhooks {
		if post.Claims["launch"] == launchID {
			posts = append(posts, post)
		}
	}
	return posts
}

// Launch claims for the survey host under test (spec §3.2), with overrides.
func (next *FakeNext) launchClaims(overrides map[string]any) map[string]any {
	now := time.Now().Unix()
	claims := map[string]any{
		"iss":              next.Issuer,
		"aud":              config.SurveyAudience,
		"sub":              "member-" + randomID()[:8],
		"questionnaire_id": "q1",
		"return_url":       next.Issuer + "/alliance/return",
		"jti":              randomID(),
		"iat":              now,
		"exp":              now + 60,
	}
	for name, value := range overrides {
		claims[name] = value
	}
	return claims
}

// A launch token for claims, signed with Next's key for alg; header adds to the header.
func (next *FakeNext) launchToken(claims map[string]any, alg string, header map[string]any) string {
	fullHeader := map[string]any{"typ": launchTyp}
	for name, value := range header {
		fullHeader[name] = value
	}
	return signJWT(next.Keys[alg], claims, fullHeader)
}

func (next *FakeNext) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	switch {
	case request.Method == http.MethodGet && request.URL.Path == "/.well-known/jwks.json":
		next.mu.Lock()
		next.keySetFetches++
		next.lastFetch = time.Now()
		next.mu.Unlock()
		response.Header().Set("Content-Type", "application/json")
		json.NewEncoder(response).Encode(next.keySet())

	case request.Method == http.MethodGet && request.URL.Path == attackerKeySetPath:
		response.Header().Set("Content-Type", "application/json")
		json.NewEncoder(response).Encode(KeySet{Keys: []map[string]any{attackerKey.PublicJWK()}})

	case request.Method == http.MethodGet && request.URL.Path == attackerCertificatePath:
		response.Header().Set("Content-Type", "application/x-pem-file")
		pem.Encode(response, &pem.Block{Type: "CERTIFICATE", Bytes: attackerKey.certificate()})

	case request.Method == http.MethodPost && request.URL.Path == "/api/alliance/results":
		body, _ := io.ReadAll(request.Body)
		token := strings.TrimSpace(string(body))
		header, claims, _ := decodeJWT(token)
		launchID, _ := claims["launch"].(string)

		next.mu.Lock()
		answered := http.StatusNoContent
		if pending := next.answers[launchID]; len(pending) > 0 {
			answered, next.answers[launchID] = pending[0], pending[1:]
		}
		next.webhooks = append(next.webhooks, Webhook{
			At:          time.Now(),
			ContentType: request.Header.Get("Content-Type"),
			Token:       token,
			Header:      header,
			Claims:      claims,
			Answered:    answered,
		})
		next.mu.Unlock()
		response.WriteHeader(answered)

	default:
		http.NotFound(response, request)
	}
}
