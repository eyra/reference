package conformance

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// spec §3 and §4: the survey host's launch and result, against the fake Next.

func launch(t *testing.T, token string) Response {
	t.Helper()
	response := get(t, config.LaunchURL+"?"+url.Values{"launch_token": {token}}.Encode())
	assertDocumented(t, "survey-host", "GET", "/launch", response.Status)
	return response
}

type opened struct {
	launch Response
	url    string // the questionnaire's
	cookie string // the launching browser's
	claims map[string]any
}

// A launch the host accepts and opens.
func open(t *testing.T, claims map[string]any) opened {
	t.Helper()
	response := launch(t, next.launchToken(claims, "ES256", nil))
	if !response.redirected() {
		t.Fatalf("launch answered %d: %s", response.Status, response.Body)
	}
	var cookies []string
	for _, cookie := range response.Cookies {
		cookies = append(cookies, cookie.Name+"="+cookie.Value)
	}
	return opened{response, resolve(t, response.Location, config.LaunchURL), strings.Join(cookies, "; "), claims}
}

// A refused launch: the host's own error page, never a redirect (spec §3.3).
func assertRefused(t *testing.T, token string) {
	t.Helper()
	response := launch(t, token)
	if response.Status < 400 || response.Status >= 500 || response.Location != "" {
		t.Errorf("launch answered %d with Location %q, want a 4xx error page without", response.Status, response.Location)
	}
}

// The host's key set, fetched as Next fetches it (spec §1.3): from the
// registered URL, following at most 3 redirects, each to the same host name
// (in any letter case) over https or the registered URL's own scheme.
func hostKeySet(t *testing.T) KeySet {
	t.Helper()
	const maxRedirects = 3
	registered, err := url.Parse(config.SurveyKeySetURL)
	if err != nil {
		t.Fatalf("SURVEY_HOST_JWKS_URL: %v", err)
	}
	target := config.SurveyKeySetURL
	response := get(t, target)
	for redirects := 0; isKeySetRedirect(response.Status); redirects++ {
		next, err := url.Parse(resolve(t, response.Location, target))
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case redirects == maxRedirects:
			t.Fatalf("spec §1.3: the host's key set redirects more than %d times from %s", maxRedirects, config.SurveyKeySetURL)
		case next.Scheme != "https" && next.Scheme != registered.Scheme:
			t.Fatalf("spec §1.3: the host's key set redirects to %s, not over https", next)
		case !strings.EqualFold(next.Hostname(), registered.Hostname()):
			t.Fatalf("spec §1.3: the host's key set redirects to %s, another host than %s; register the URL it is finally served from", next, config.SurveyKeySetURL)
		}
		target = next.String()
		response = get(t, target)
	}
	if response.Status != http.StatusOK {
		t.Fatalf("the host's key set at %s answered %d", target, response.Status)
	}
	var keySet KeySet
	mustUnmarshal(t, response.Body, &keySet)
	return keySet
}

func isKeySetRedirect(status int) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	}
	return false
}

// The result token in a return to Next, checked by spec §4.1 and §4.3.
func returnedResult(t *testing.T, location string, launchClaims map[string]any) map[string]any {
	t.Helper()
	target := resolve(t, location, config.LaunchURL)
	if !isReturn(target, launchClaims) {
		t.Fatalf("returned to %s, not return_url %s with its query and a result", target, launchClaims["return_url"])
	}
	return assertResult(t, queryOf(t, target).Get("result"), launchClaims)
}

// Whether target is the launch's return_url, with its query kept and a result added (spec §4.3).
func isReturn(target string, launchClaims map[string]any) bool {
	got, errGot := url.Parse(target)
	want, errWant := url.Parse(launchClaims["return_url"].(string))
	if errGot != nil || errWant != nil || got.Scheme != want.Scheme || got.Host != want.Host || got.Path != want.Path {
		return false
	}
	for name, values := range want.Query() {
		if !slices.Equal(got.Query()[name], values) {
			return false
		}
	}
	return got.Query().Get("result") != ""
}

func assertResult(t *testing.T, token string, launch map[string]any) map[string]any {
	t.Helper()
	header, claims, err := decodeJWT(token)
	if err != nil {
		t.Fatalf("result: %v", err)
	}
	assertShape(t, "jwt-header.schema.json", header)
	if header["typ"] != resultTyp {
		t.Errorf("typ %v, want %s", header["typ"], resultTyp)
	}
	if !verifyJWT(token, hostKeySet(t)) {
		t.Error("the result's signature doesn't verify with the host's key set")
	}
	assertShape(t, "result-token.schema.json", claims)
	want := map[string]any{
		"iss": config.SurveyIssuer, "aud": next.Issuer, "sub": launch["sub"],
		"questionnaire_id": launch["questionnaire_id"], "launch": launch["jti"],
	}
	for name, value := range want {
		if claims[name] != value {
			t.Errorf("result %s is %v, want %v", name, claims[name], value)
		}
	}
	exp, _ := claims["exp"].(float64)
	iat, _ := claims["iat"].(float64)
	if int64(exp) <= time.Now().Unix() || exp-iat > 5*60 {
		t.Errorf("result lives from %v to %v: expired, or longer than 5 minutes", iat, exp)
	}
	return claims
}

// The webhook posts for a launch, once at least count arrived.
func webhooks(t *testing.T, launchID string, count int) []Webhook {
	t.Helper()
	if !eventually(config.WebhookRetryWait, func() bool { return len(next.webhooksFor(launchID)) >= count }) {
		t.Fatalf("%d webhook posts for launch %s, want %d", len(next.webhooksFor(launchID)), launchID, count)
	}
	return next.webhooksFor(launchID)
}

func expectStatus(t *testing.T, claims map[string]any, status string, reason any) {
	t.Helper()
	// A reason is the host's own: checked only where the driver gives one
	if claims["status"] != status || (reason != nil && claims["reason"] != reason) {
		t.Errorf("status %v with reason %v, want %s with %v", claims["status"], claims["reason"], status, reason)
	}
}

func TestSurveyHost(t *testing.T) {
	t.Run("spec §1.5 the host's result keys are a key set of public keys", func(t *testing.T) {
		assertShape(t, "jwks.schema.json", hostKeySet(t))
	})

	t.Run("spec §3.3 a launch without a token is refused", func(t *testing.T) {
		response := get(t, config.LaunchURL)
		if response.Status < 400 || response.Status >= 500 || response.Location != "" {
			t.Errorf("answered %d with Location %q", response.Status, response.Location)
		}
	})

	t.Run("spec §3.3 a launch with a valid ES256 or RS256 token opens the questionnaire without the token in the URL", func(t *testing.T) {
		for _, alg := range []string{"ES256", "RS256"} {
			claims := next.launchClaims(nil)
			response := launch(t, next.launchToken(claims, alg, nil))
			if !response.redirected() || strings.Contains(response.Location, "launch_token") ||
				isReturn(resolve(t, response.Location, config.LaunchURL), claims) {
				t.Errorf("%s: answered %d with Location %q, want the questionnaire", alg, response.Status, response.Location)
			}
		}
	})

	t.Run("spec §3.3 the questionnaire is served with Referrer-Policy: no-referrer", func(t *testing.T) {
		questionnaire := open(t, next.launchClaims(nil))
		page := getWithCookie(t, questionnaire.url, questionnaire.cookie)
		if page.Status != http.StatusOK || page.Header.Get("Referrer-Policy") != "no-referrer" {
			t.Errorf("answered %d with Referrer-Policy %q", page.Status, page.Header.Get("Referrer-Policy"))
		}
	})

	t.Run("spec §3.3 a launch with a token used before is refused", func(t *testing.T) {
		token := next.launchToken(next.launchClaims(nil), "ES256", nil)
		if first := launch(t, token); !first.redirected() {
			t.Fatalf("first use: answered %d", first.Status)
		}
		assertRefused(t, token)
	})

	t.Run("spec §3.3 a launch for another audience or from another issuer is refused", func(t *testing.T) {
		assertRefused(t, next.launchToken(next.launchClaims(map[string]any{"aud": "https://other.example"}), "ES256", nil))
		assertRefused(t, next.launchToken(next.launchClaims(map[string]any{"iss": "https://other.example"}), "ES256", nil))
	})

	t.Run("spec §1.4, §3.3 an expired launch is refused, after at most 30 seconds of clock skew", func(t *testing.T) {
		now := time.Now().Unix()
		// Well past the skew, so a host whose clock is a little behind still refuses it
		assertRefused(t, next.launchToken(next.launchClaims(map[string]any{"iat": now - 200, "exp": now - 140}), "ES256", nil))
	})

	t.Run("spec §1.4, §3.2 a launch without a kid or without a required claim is refused", func(t *testing.T) {
		withoutKid := map[string]any{"alg": "ES256", "typ": launchTyp}
		assertRefused(t, signWithHeader(next.Keys["ES256"], withoutKid, next.launchClaims(nil)))

		for _, claim := range []string{"jti", "return_url", "sub", "questionnaire_id", "exp"} {
			claims := next.launchClaims(nil)
			delete(claims, claim)
			assertRefused(t, next.launchToken(claims, "ES256", nil))
		}
	})

	t.Run("spec §1.4, §3.3 a launch with another token type is refused", func(t *testing.T) {
		assertRefused(t, next.launchToken(next.launchClaims(nil), "ES256", map[string]any{"typ": "JWT"}))
	})

	t.Run("spec §1.4, §3.3 an unsigned launch (alg none) is refused", func(t *testing.T) {
		header := encodePart(map[string]any{"alg": "none", "kid": next.Keys["ES256"].Kid, "typ": launchTyp})
		assertRefused(t, header+"."+encodePart(next.launchClaims(nil))+".")
	})

	t.Run("spec §1.4, §3.3 a launch signed HS256 with Next's public key as the secret is refused", func(t *testing.T) {
		for _, key := range next.Keys {
			jwk, _ := json.Marshal(key.PublicJWK())
			for _, secret := range [][]byte{key.PublicPEM(), jwk} {
				header := map[string]any{"kid": key.Kid, "typ": launchTyp}
				assertRefused(t, signHS256(secret, header, next.launchClaims(nil)))
			}
		}
	})

	t.Run("spec §1.4 a launch whose alg doesn't fit its key is refused", func(t *testing.T) {
		// Signed RS256 with Next's RSA key, but naming Next's EC key
		header := map[string]any{"typ": launchTyp, "kid": next.Keys["ES256"].Kid}
		assertRefused(t, signJWT(next.Keys["RS256"], next.launchClaims(nil), header))
	})

	t.Run("spec §3.3 a launch whose signature doesn't match is refused", func(t *testing.T) {
		parts := strings.Split(next.launchToken(next.launchClaims(nil), "ES256", nil), ".")
		other := encodePart(next.launchClaims(map[string]any{"sub": "someone-else"}))
		assertRefused(t, parts[0]+"."+other+"."+parts[2])
	})

	t.Run("spec §1.4 the host never takes a key from the token's header", func(t *testing.T) {
		attacker := generateKey("ES256")
		assertRefused(t, signJWT(attacker, next.launchClaims(nil), map[string]any{"typ": launchTyp, "jwk": attacker.PublicJWK()}))
		// jku, x5u and x5c lead to the attacker's key: a key set and a certificate it serves, and
		// the certificate itself
		for header, value := range map[string]any{
			"jku": next.Issuer + attackerKeySetPath,
			"x5u": next.Issuer + attackerCertificatePath,
			"x5c": []string{base64.StdEncoding.EncodeToString(attackerKey.certificate())},
		} {
			assertRefused(t, signJWT(attackerKey, next.launchClaims(nil), map[string]any{"typ": launchTyp, header: value}))
		}
	})

	t.Run("spec §1.5 a new key of Next's works at once: ten launches with it share one fetch of the key set", func(t *testing.T) {
		open(t, next.launchClaims(nil)) // the host has Next's key set
		// An unknown kid may refetch the set only once a minute: wait for that minute. Without a
		// fetch in this run, the host may have fetched just before it, in an earlier run.
		last := next.lastKeySetFetch()
		if last.IsZero() {
			last = time.Now()
		}
		if wait := time.Until(last.Add(61 * time.Second)); wait > 0 {
			t.Logf("waiting %s for a minute since the last fetch of Next's key set", wait.Round(time.Second))
			time.Sleep(wait)
		}
		rotated := next.rotate()
		before := next.fetches()

		statuses := make([]int, 10)
		errs := make([]error, 10)
		var wait sync.WaitGroup
		for i := range statuses {
			wait.Go(func() {
				token := signJWT(rotated, next.launchClaims(nil), map[string]any{"typ": launchTyp})
				response, err := client.Get(config.LaunchURL + "?" + url.Values{"launch_token": {token}}.Encode())
				if errs[i] = err; err == nil {
					statuses[i] = response.StatusCode
					response.Body.Close()
				}
			})
		}
		wait.Wait()
		for i, status := range statuses {
			if status != http.StatusFound && status != http.StatusSeeOther && status != http.StatusTemporaryRedirect {
				t.Errorf("launch %d answered %d (%v)", i, status, errs[i])
			}
		}
		if fetched := next.fetches() - before; fetched != 1 {
			t.Errorf("fetched Next's key set %d times, want once", fetched)
		}

		// Right after, made-up key IDs don't fetch it again
		before = next.fetches()
		unknown := generateKey("ES256")
		for range 3 {
			assertRefused(t, signJWT(unknown, next.launchClaims(nil), map[string]any{"typ": launchTyp}))
		}
		if fetched := next.fetches() - before; fetched != 0 {
			t.Errorf("unknown key IDs fetched Next's key set %d times within a minute", fetched)
		}
	})

	t.Run("reference: the questionnaire can't be seen or answered without the launching browser's cookie", func(t *testing.T) {
		referenceOnly(t)
		questionnaire := open(t, next.launchClaims(nil))
		for name, response := range map[string]Response{
			"seen without the cookie":        get(t, questionnaire.url),
			"answered without the cookie":    driveAnswer(t, questionnaire.url, "", "completed"),
			"answered with another's cookie": driveAnswer(t, questionnaire.url, "questionnaire_session=someone-elses", "completed"),
		} {
			if response.Status < 400 {
				t.Errorf("%s: answered %d", name, response.Status)
			}
		}
		if page := getWithCookie(t, questionnaire.url, questionnaire.cookie); page.Status != http.StatusOK {
			t.Errorf("with the cookie: answered %d", page.Status)
		}
	})

	t.Run("reference: the questionnaire is bound with an HttpOnly, SameSite cookie", func(t *testing.T) {
		referenceOnly(t)
		questionnaire := open(t, next.launchClaims(nil))
		if len(questionnaire.launch.Cookies) == 0 {
			t.Fatal("no cookie")
		}
		for _, cookie := range questionnaire.launch.Cookies {
			if !cookie.HttpOnly || (cookie.SameSite != http.SameSiteLaxMode && cookie.SameSite != http.SameSiteStrictMode) {
				t.Errorf("cookie %s: HttpOnly %v, SameSite %v", cookie.Name, cookie.HttpOnly, cookie.SameSite)
			}
		}
	})

	for _, result := range []struct {
		status string
		reason any
	}{{"completed", nil}, {"incomplete", nil}, {"unavailable", screenoutReason}} {
		t.Run("spec §4 "+result.status+" comes back by return and by webhook, each with its own token", func(t *testing.T) {
			questionnaire := open(t, next.launchClaims(nil))
			answered := driveAnswer(t, questionnaire.url, questionnaire.cookie, result.status)
			if !answered.redirected() {
				t.Fatalf("answer: %d", answered.Status)
			}
			returned := returnedResult(t, answered.Location, questionnaire.claims)
			expectStatus(t, returned, result.status, result.reason)

			if !config.Webhook {
				return
			}
			posted := webhooks(t, questionnaire.claims["jti"].(string), 1)[0]
			if posted.ContentType != "application/jwt" {
				t.Errorf("webhook Content-Type %q, want application/jwt", posted.ContentType)
			}
			webhook := assertResult(t, posted.Token, questionnaire.claims)
			expectStatus(t, webhook, result.status, result.reason)
			if webhook["jti"] == returned["jti"] {
				t.Error("the webhook and the return carry the same token")
			}
		})
	}

	t.Run("reference: a questionnaire session ends with its result", func(t *testing.T) {
		referenceOnly(t)
		questionnaire := open(t, next.launchClaims(nil))
		driveAnswer(t, questionnaire.url, questionnaire.cookie, "completed")
		if again := getWithCookie(t, questionnaire.url, questionnaire.cookie); again.Status < 400 {
			t.Errorf("after the result: answered %d", again.Status)
		}
	})

	t.Run("spec §4.3 the return keeps the query return_url already has", func(t *testing.T) {
		claims := next.launchClaims(map[string]any{"return_url": next.Issuer + "/alliance/return?task=7"})
		questionnaire := open(t, claims)
		answered := driveAnswer(t, questionnaire.url, questionnaire.cookie, "completed")
		if task := queryOf(t, resolve(t, answered.Location, questionnaire.url)).Get("task"); task != "7" {
			t.Errorf("task %q, want 7", task)
		}
		returnedResult(t, answered.Location, claims)
	})

	t.Run("spec §3.4 a closed questionnaire comes back unavailable at once, by return and webhook", func(t *testing.T) {
		claims := next.launchClaims(map[string]any{"questionnaire_id": config.ClosedQuestionnaire})
		response := launch(t, next.launchToken(claims, "ES256", nil))
		if got := returnedResult(t, response.Location, claims)["status"]; got != "unavailable" {
			t.Errorf("returned %v, want unavailable", got)
		}
		if !config.Webhook {
			return
		}
		posted := webhooks(t, claims["jti"].(string), 1)[0]
		if got := assertResult(t, posted.Token, claims)["status"]; got != "unavailable" {
			t.Errorf("webhook %v, want unavailable", got)
		}
	})

	t.Run("reference: a questionnaire the member finished in an earlier launch comes back completed at once", func(t *testing.T) {
		referenceOnly(t)
		first := open(t, next.launchClaims(nil))
		if answered := driveAnswer(t, first.url, first.cookie, "completed"); !answered.redirected() {
			t.Fatalf("first answer: %d", answered.Status)
		}

		claims := next.launchClaims(map[string]any{"sub": first.claims["sub"], "questionnaire_id": first.claims["questionnaire_id"]})
		again := launch(t, next.launchToken(claims, "ES256", nil))
		if got := returnedResult(t, again.Location, claims)["status"]; got != "completed" {
			t.Errorf("returned %v, want completed", got)
		}
	})

	t.Run("spec §4.4 the webhook retries with a new token for every attempt until Next answers 204, then stops", func(t *testing.T) {
		if !config.Webhook {
			t.Skip("SURVEY_HOST_WEBHOOK=off")
		}
		claims := next.launchClaims(map[string]any{"questionnaire_id": config.ClosedQuestionnaire})
		launchID := claims["jti"].(string)
		next.answerWebhooks(launchID, http.StatusInternalServerError, http.StatusInternalServerError)
		launch(t, next.launchToken(claims, "ES256", nil))

		posts := webhooks(t, launchID, 3)
		// Long enough for a fourth post, if the backoff grew once more
		time.Sleep(max(config.WebhookRetryWait/2, 2*posts[2].At.Sub(posts[1].At)))
		if after := len(next.webhooksFor(launchID)); after != 3 {
			t.Errorf("%d posts, want 3: kept posting after a 204", after)
		}
		tokens := map[any]bool{}
		for i, post := range posts[:3] {
			want := []int{500, 500, 204}[i]
			if post.Answered != want {
				t.Errorf("post %d was answered %d, want %d", i, post.Answered, want)
			}
			tokens[assertResult(t, post.Token, claims)["jti"]] = true
		}
		if len(tokens) != 3 {
			t.Errorf("%d different tokens in 3 posts", len(tokens))
		}
	})
}

// Skips a check of the reference backends' own behaviour, which the specification doesn't
// require, unless REFERENCE_BEHAVIOUR=on.
func referenceOnly(t *testing.T) {
	t.Helper()
	if !config.ReferenceBehaviour {
		t.Skip("the reference backends' own behaviour: REFERENCE_BEHAVIOUR=on")
	}
}
