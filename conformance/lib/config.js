// What the tests need to know about the backend under test, from the environment. The
// backend must be configured to match: see ../README.md.
const env = process.env;
const required = (name) => {
  if (!env[name]) throw new Error(`Set ${name}: see conformance/README.md`);
  return env[name].replace(/\/$/, "");
};

const surveyUrl = required("SURVEY_HOST_URL");
const nextUrl = (env.NEXT_URL ?? "http://127.0.0.1:4900").replace(/\/$/, "");

export const config = {
  // The identity provider's issuer: discovery is at <issuer>/.well-known/openid-configuration
  identityProviderIssuer: required("IDENTITY_PROVIDER_ISSUER"),
  // The survey host's base URL; its launch URL, audience, issuer and key set default from it
  surveyUrl,
  launchUrl: env.SURVEY_HOST_LAUNCH_URL ?? `${surveyUrl}/launch`,
  surveyAudience: env.SURVEY_HOST_AUDIENCE ?? surveyUrl,
  surveyIssuer: env.SURVEY_HOST_ISSUER ?? surveyUrl,
  surveyKeySetUrl: env.SURVEY_HOST_JWKS_URL ?? `${surveyUrl}/.well-known/jwks.json`,
  // The fake Next the backend is configured with
  nextUrl,
  clientId: env.CLIENT_ID ?? "next",
  clientSecret: env.CLIENT_SECRET ?? "conformance-secret",
  redirectUri: `${nextUrl}/auth/callback`,
  // A questionnaire ID the survey host treats as closed
  closedQuestionnaire: env.CLOSED_QUESTIONNAIRE ?? "closed",
};
