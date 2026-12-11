package conformance

import (
	"html"
	"net/http"
	"net/url"
	"regexp"
	"testing"
)

// The specification says nothing about a backend's own pages: how a member signs in at the
// identity provider, or how a participant answers a questionnaire. The tests that need those
// steps go through these two functions, which know the pages of the backends in this
// repository. To test another backend, change them for its pages.

var (
	formAction = regexp.MustCompile(`<form method="post" action="([^"]+)"`)
	requestID  = regexp.MustCompile(`name="request" value="([^"]+)"`)
)

// Follows an authorization request to the identity provider and signs in there as sub with
// email. Returns the provider's last answer: the redirect back to Next.
func driveSignIn(t *testing.T, authorizeURL, sub, email string) Response {
	t.Helper()
	pageURL := authorizeURL
	page := get(t, pageURL)
	if page.Status != http.StatusOK {
		t.Fatalf("authorization request answered %d", page.Status)
	}
	action := formAction.FindStringSubmatch(page.Body)
	request := requestID.FindStringSubmatch(page.Body)
	if action == nil || request == nil {
		t.Fatalf("no sign-in form on %s:\n%s", pageURL, page.Body)
	}
	form := url.Values{"request": {html.UnescapeString(request[1])}, "sub": {sub}, "email": {email}}
	return postForm(t, resolve(t, html.UnescapeString(action[1]), pageURL), form, nil, "")
}

// Answers the questionnaire at questionnaireURL so that it ends in status: "completed",
// "incomplete", or "unavailable" as a screen-out with reason screenoutReason. Uses the
// launching browser's cookie. Returns the host's answer.
func driveAnswer(t *testing.T, questionnaireURL, cookie, status string) Response {
	t.Helper()
	action := map[string]string{"completed": "complete", "incomplete": "stop", "unavailable": "screenout"}[status]
	return postForm(t, questionnaireURL, url.Values{"action": {action}}, nil, cookie)
}

// The reason the screen-out above gives with unavailable.
const screenoutReason = "screenout"
