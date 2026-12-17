package conformance

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// HTTP as the tests need it: no automatic redirects, cookies passed by hand.

var client = &http.Client{
	Timeout:       30 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

type Response struct {
	Status   int
	Header   http.Header
	Body     string
	Location string
	Cookies  []*http.Cookie
}

func (response Response) redirected() bool {
	return response.Status == http.StatusFound || response.Status == http.StatusSeeOther ||
		response.Status == http.StatusTemporaryRedirect
}

// A request with optional form body, extra headers and a Cookie header.
func do(t *testing.T, method, target string, form url.Values, headers map[string]string, cookie string) Response {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	request, err := http.NewRequest(method, target, body)
	if err != nil {
		t.Fatalf("%s %s: %v", method, target, err)
	}
	if form != nil {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	if cookie != "" {
		request.Header.Set("Cookie", cookie)
	}

	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("%s %s: %v", method, target, err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("%s %s: reading the body: %v", method, target, err)
	}
	return Response{
		Status:   response.StatusCode,
		Header:   response.Header,
		Body:     string(data),
		Location: response.Header.Get("Location"),
		Cookies:  response.Cookies(),
	}
}

func get(t *testing.T, target string) Response {
	t.Helper()
	return do(t, http.MethodGet, target, nil, nil, "")
}

func getWithCookie(t *testing.T, target, cookie string) Response {
	t.Helper()
	return do(t, http.MethodGet, target, nil, nil, cookie)
}

func postForm(t *testing.T, target string, form url.Values, headers map[string]string, cookie string) Response {
	t.Helper()
	return do(t, http.MethodPost, target, form, headers, cookie)
}

// A Location, absolute against the URL it came from.
func resolve(t *testing.T, location, base string) string {
	t.Helper()
	baseURL, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := baseURL.Parse(location)
	if err != nil {
		t.Fatalf("Location %q: %v", location, err)
	}
	return resolved.String()
}

func queryOf(t *testing.T, target string) url.Values {
	t.Helper()
	parsed, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.Query()
}

// Waits up to wait for done, checking every 50 ms.
func eventually(wait time.Duration, done func() bool) bool {
	until := time.Now().Add(wait)
	for !done() {
		if time.Now().After(until) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
	return true
}
