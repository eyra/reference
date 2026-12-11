<?php
// The identity provider (spec §2), as a test sign-in: an OpenID Connect provider with
// discovery, the Authorization Code flow with PKCE (S256) and one client per Next
// environment. Instead of a password, the member types the sub and email the ID token
// carries; email_verified is always true. See README.md beside it.

declare(strict_types=1);

namespace Reference\IdentityProvider;

use Reference\Common\Http;
use Reference\Common\Jwt;
use Reference\Common\Store;
use Reference\Config;

final class IdentityProvider
{
    private const CODE_LIFETIME = 60;
    private const REQUEST_LIFETIME = 10 * 60;
    private const ID_TOKEN_LIFETIME = 5 * 60;
    // spec §2.3: letters, digits, '.', '_' and '-'
    private const SUB = '/\A[A-Za-z0-9._-]+\z/';
    // RFC 7636 §4.1, §4.2: a verifier, and an S256 challenge, are 43 to 128 unreserved characters
    private const PKCE_VALUE = '/\A[A-Za-z0-9._~-]{43,128}\z/';

    public function __construct(
        private readonly Config $config,
        private readonly Store $store,
        private readonly string $issuer, // this provider's base URL, e.g. https://…/php/idp
        private readonly string $basePath, // its path, e.g. /php/idp
    ) {
    }

    public function handle(string $method, string $path): void
    {
        match ([$method, $path]) {
            ['GET', '/.well-known/openid-configuration'] => $this->configuration(),
            ['GET', '/.well-known/jwks.json'] => Http::json(200, ['keys' => [$this->key()['public_jwk']]]),
            ['GET', '/authorize'] => $this->authorize($_GET),
            ['POST', '/authorize'] => $this->signIn($_POST),
            ['POST', '/token'] => $this->token($_POST),
            default => Http::error(404, 'Not found'),
        };
    }

    // spec §2.1: discovery
    private function configuration(): void
    {
        Http::json(200, [
            'issuer' => $this->issuer,
            'authorization_endpoint' => $this->issuer . '/authorize',
            'token_endpoint' => $this->issuer . '/token',
            'jwks_uri' => $this->issuer . '/.well-known/jwks.json',
            'response_types_supported' => ['code'],
            'subject_types_supported' => ['public'],
            'id_token_signing_alg_values_supported' => ['RS256'],
            'code_challenge_methods_supported' => ['S256'],
            'token_endpoint_auth_methods_supported' => ['client_secret_post', 'client_secret_basic'],
            'scopes_supported' => ['openid', 'email'],
            'claims_supported' => ['sub', 'email', 'email_verified'],
        ]);
    }

    // The sign-in page, for an authorization request from Next
    private function authorize(array $params): void
    {
        $next = $this->config->nextByClientId($params['client_id'] ?? null);

        // Never redirect to an unregistered client or redirect URI (spec §2.1)
        if ($next === null || ($params['redirect_uri'] ?? null) !== $next['redirect_uri']) {
            Http::error(400, 'Unknown client or redirect URI.');
            return;
        }
        if (($params['response_type'] ?? null) !== 'code'
            || ($params['code_challenge_method'] ?? null) !== 'S256'
            || !preg_match(self::PKCE_VALUE, (string) ($params['code_challenge'] ?? ''))) {
            Http::error(400, 'Only the Authorization Code flow with PKCE (S256) is supported.');
            return;
        }
        foreach (['scope', 'state', 'nonce'] as $name) {
            if (isset($params[$name]) && !is_string($params[$name])) {
                Http::error(400, "Not a valid $name.");
                return;
            }
        }
        if (!in_array('openid', explode(' ', $params['scope'] ?? ''), true)) {
            Http::error(400, 'The scope must include openid.');
            return;
        }

        $requestId = Jwt::randomId();
        $this->store->put("authorization:$requestId", [
            'client_id' => $next['client_id'],
            'redirect_uri' => $next['redirect_uri'],
            'state' => $params['state'] ?? null,
            'nonce' => $params['nonce'] ?? null,
            'code_challenge' => $params['code_challenge'],
        ], time() + self::REQUEST_LIFETIME);

        $action = Http::escape($this->basePath . '/authorize');
        $requestId = Http::escape($requestId);
        Http::html(200, 'Sign in', <<<HTML
            <p>This is a test sign-in: type the member ID (<code>sub</code>) and email to sign in with.</p>
            <form method="post" action="$action">
              <input type="hidden" name="request" value="$requestId">
              <p><label>Member ID <input name="sub" data-testid="sub" required></label></p>
              <p><label>Email <input name="email" type="email" data-testid="email" required></label></p>
              <p><button type="submit" data-testid="sign-in">Sign in</button></p>
            </form>
            HTML);
    }

    // Signs the member in and sends them back to Next with an authorization code
    private function signIn(array $form): void
    {
        $requestKey = 'authorization:' . ($form['request'] ?? '');
        $sub = (string) ($form['sub'] ?? '');
        $email = (string) ($form['email'] ?? '');

        if (!preg_match(self::SUB, $sub) || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            Http::error(400, 'Not a valid member ID and email: go back and try again.');
            return;
        }
        // Used once: of two sign-ins with one request, only one gets it
        $request = $this->store->take($requestKey);
        if ($request === null) {
            Http::error(400, 'This sign-in has expired: start again from Next.');
            return;
        }

        $code = Jwt::randomId();
        $this->store->put("code:$code", $request + ['sub' => $sub, 'email' => $email], time() + self::CODE_LIFETIME);

        $query = array_filter(['code' => $code, 'state' => $request['state']], fn ($value) => $value !== null);
        Http::redirect($request['redirect_uri'] . '?' . http_build_query($query));
    }

    // Exchanges a code for an ID token (spec §2.1, §2.2)
    private function token(array $form): void
    {
        $next = $this->authenticateClient($form);
        if ($next === null) {
            Http::json(401, ['error' => 'invalid_client']);
            return;
        }

        // A code works once, for its client, redirect URI and PKCE challenge
        $grant = ($form['grant_type'] ?? null) === 'authorization_code'
            ? $this->store->take('code:' . ($form['code'] ?? ''))
            : null;
        $verifier = (string) ($form['code_verifier'] ?? '');

        if ($grant === null
            || !preg_match(self::PKCE_VALUE, $verifier)
            || $grant['client_id'] !== $next['client_id']
            || ($form['redirect_uri'] ?? null) !== $grant['redirect_uri']
            || !hash_equals($grant['code_challenge'], Jwt::b64(hash('sha256', $verifier, true)))) {
            Http::json(400, ['error' => 'invalid_grant']);
            return;
        }

        Http::json(200, [
            'access_token' => Jwt::randomId(),
            'token_type' => 'Bearer',
            'expires_in' => self::ID_TOKEN_LIFETIME,
            'id_token' => $this->idToken($grant),
        ]);
    }

    // The client's credentials, from an Authorization: Basic header (client_secret_basic) or
    // else from the form (client_secret_post); the secret compared in constant time
    private function authenticateClient(array $form): ?array
    {
        $authorization = $_SERVER['HTTP_AUTHORIZATION'] ?? null;
        if ($authorization === null && isset($_SERVER['PHP_AUTH_USER'])) {
            // Apache and some FastCGI setups hand PHP a Basic header only as these two
            [$id, $secret] = array_map('urldecode', [$_SERVER['PHP_AUTH_USER'], $_SERVER['PHP_AUTH_PW'] ?? '']);
        } elseif ($authorization !== null) {
            $decoded = str_starts_with($authorization, 'Basic ')
                ? base64_decode(substr($authorization, 6), true)
                : false;
            if ($decoded === false || !str_contains($decoded, ':')) {
                return null;
            }
            // RFC 6749 §2.3.1: both parts are form-encoded
            [$id, $secret] = array_map('urldecode', explode(':', $decoded, 2));
        } else {
            $id = $form['client_id'] ?? null;
            $secret = $form['client_secret'] ?? null;
        }

        $next = $this->config->nextByClientId($id);
        return $next !== null && is_string($secret) && hash_equals($next['client_secret'], $secret) ? $next : null;
    }

    private function idToken(array $grant): string
    {
        $now = time();
        $claims = [
            'iss' => $this->issuer,
            'aud' => $grant['client_id'],
            'sub' => $grant['sub'],
            'email' => $grant['email'],
            'email_verified' => true,
            'iat' => $now,
            'exp' => $now + self::ID_TOKEN_LIFETIME,
        ];
        if ($grant['nonce'] !== null) {
            $claims['nonce'] = $grant['nonce'];
        }
        return Jwt::sign($this->key(), $claims);
    }

    private function key(): array
    {
        return $this->store->signingKey('identity-provider');
    }
}
