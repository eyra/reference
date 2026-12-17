package conformance

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// What the tests need to know about the backends under test, from the environment. The
// backends must be configured to match: see README.md.
type Config struct {
	// The identity provider's issuer: discovery is at <issuer>/.well-known/openid-configuration
	IdentityProviderIssuer string
	// The survey host's base URL; its launch URL, audience, issuer and key set default from it
	SurveyURL       string
	LaunchURL       string
	SurveyAudience  string
	SurveyIssuer    string
	SurveyKeySetURL string
	// The fake Next the backends are configured with: its issuer, and where it listens
	NextURL      string
	NextListen   string
	ClientID     string
	ClientSecret string
	RedirectURI  string
	// A questionnaire ID the survey host treats as closed
	ClosedQuestionnaire string
	// Whether the survey host posts results to Next's webhook (spec §4.4, recommended), and
	// how long to wait for a retry to arrive
	Webhook          bool
	WebhookRetryWait time.Duration
	// Whether to check the reference backends' own behaviour too, beyond the specification
	ReferenceBehaviour bool
	// The specification's folder, for its JSON Schemas and OpenAPI documents
	SpecDir string
}

var config Config

func loadConfig() error {
	var missing []string
	required := func(name string) string {
		value := strings.TrimSuffix(os.Getenv(name), "/")
		if value == "" {
			missing = append(missing, name)
		}
		return value
	}
	optional := func(name, fallback string) string {
		if value := os.Getenv(name); value != "" {
			return strings.TrimSuffix(value, "/")
		}
		return fallback
	}

	retryWait, err := strconv.Atoi(optional("WEBHOOK_RETRY_WAIT", "10"))
	if err != nil {
		missing = append(missing, "WEBHOOK_RETRY_WAIT as seconds")
	}
	survey := required("SURVEY_HOST_URL")
	next := optional("NEXT_URL", "http://127.0.0.1:4900")
	config = Config{
		IdentityProviderIssuer: required("IDENTITY_PROVIDER_ISSUER"),
		SurveyURL:              survey,
		LaunchURL:              optional("SURVEY_HOST_LAUNCH_URL", survey+"/launch"),
		SurveyAudience:         optional("SURVEY_HOST_AUDIENCE", survey),
		SurveyIssuer:           optional("SURVEY_HOST_ISSUER", survey),
		SurveyKeySetURL:        optional("SURVEY_HOST_JWKS_URL", survey+"/.well-known/jwks.json"),
		NextURL:                next,
		NextListen:             os.Getenv("NEXT_LISTEN"),
		ClientID:               optional("CLIENT_ID", "next"),
		ClientSecret:           optional("CLIENT_SECRET", "conformance-secret"),
		RedirectURI:            next + "/auth/callback",
		ClosedQuestionnaire:    optional("CLOSED_QUESTIONNAIRE", "closed"),
		Webhook:                optional("SURVEY_HOST_WEBHOOK", "on") != "off",
		WebhookRetryWait:       time.Duration(retryWait) * time.Second,
		ReferenceBehaviour:     os.Getenv("REFERENCE_BEHAVIOUR") == "on",
		SpecDir:                optional("SPEC_DIR", specDir()),
	}

	if config.NextListen == "" {
		if issuer, err := url.Parse(next); err == nil {
			config.NextListen = issuer.Host
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("set %s: see conformance/README.md", strings.Join(missing, " and "))
	}
	return nil
}

// spec/ beside the working directory (a binary run next to a copy), else the repository's.
func specDir() string {
	if info, err := os.Stat("spec"); err == nil && info.IsDir() {
		return "spec"
	}
	return "../spec"
}
