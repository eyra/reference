<?php
// The identity provider (spec §2): an OpenID Connect provider built from two maintained
// libraries, league/oauth2-server (OAuth 2.0: the Authorization Code flow, PKCE, client
// authentication, codes) and steverhoades/oauth2-openid-connect-server (the ID token on top).
// This file adds what a provider decides for itself: its clients and redirect URIs, its
// discovery document and key set, and its sign-in page. As a test sign-in, the member types
// the sub and email the ID token carries. See README.md beside it.

declare(strict_types=1);

namespace Reference\IdentityProvider;

use DateInterval;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7Server\ServerRequestCreator;
use Psr\Http\Message\ResponseInterface;
use Reference\Common\Http;
use Reference\Common\Keys;
use Reference\Common\Store;
use Reference\Config;

final class IdentityProvider
{
    private const REQUEST_LIFETIME = 10 * 60;
    // spec §2.3: letters, digits, '.', '_' and '-'
    private const SUB = '/\A[A-Za-z0-9._-]+\z/';

    private readonly Psr17Factory $psr17;
    private readonly Members $members;
    private readonly AuthCodes $authCodes;

    public function __construct(
        private readonly Config $config,
        private readonly Store $store,
        private readonly string $issuer, // this provider's base URL, e.g. https://…/php/idp
        private readonly string $basePath, // its path, e.g. /php/idp
    ) {
        $this->psr17 = new Psr17Factory();
        $this->members = new Members($store);
        $this->authCodes = new AuthCodes($store);
    }

    public function handle(string $method, string $path): void
    {
        match ([$method, $path]) {
            ['GET', '/.well-known/openid-configuration'] => $this->configuration(),
            ['GET', '/.well-known/jwks.json'] => Http::json(200, ['keys' => [$this->key()['public_jwk']]]),
            ['GET', '/authorize'] => $this->authorize(),
            ['POST', '/authorize'] => $this->signIn($_POST),
            ['POST', '/token'] => $this->token(),
            default => Http::error(404, 'Not found'),
        };
    }

    // The authorization server, with the Authorization Code grant: codes live 60 seconds,
    // ID tokens (and the access tokens Next ignores) 5 minutes
    private function server(): AuthorizationServer
    {
        $key = $this->key();
        $server = new AuthorizationServer(
            new Clients($this->config),
            new AccessTokens(),
            new Scopes(),
            new CryptKey($key['private_pem'], null, false),
            $this->encryptionKey(),
            new IdTokenResponse($this->members, $key['public_jwk']['kid'], $this->issuer, $this->authCodes),
        );
        $server->enableGrantType(
            new AuthCodeGrant($this->authCodes, new RefreshTokens(), new DateInterval('PT60S')),
            new DateInterval('PT5M'),
        );
        return $server;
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
            'claims_supported' => ['sub', 'email', 'email_verified', 'nonce'],
        ]);
    }

    // The sign-in page, for an authorization request from Next
    private function authorize(): void
    {
        $params = $_GET;
        $next = $this->config->nextByClientId($params['client_id'] ?? null);

        // Never redirect to an unregistered client or redirect URI, and accept only that exact
        // URI: league would also accept another port on a loopback address (spec §2.1)
        if ($next === null || ($params['redirect_uri'] ?? null) !== $next['redirect_uri']) {
            Http::error(400, 'Unknown client or redirect URI.');
            return;
        }
        // PKCE is required, with S256 (spec §2.1); league accepts a request without it from a
        // confidential client such as Next, and plain
        if (($params['code_challenge_method'] ?? null) !== 'S256' || !isset($params['code_challenge'])) {
            Http::error(400, 'The Authorization Code flow needs PKCE with S256.');
            return;
        }
        if (!is_string($params['nonce'] ?? '') || !in_array('openid', explode(' ', (string) ($params['scope'] ?? '')), true)) {
            Http::error(400, 'An OpenID Connect request needs the scope openid.');
            return;
        }

        try {
            $request = $this->server()->validateAuthorizationRequest($this->request());
        } catch (OAuthServerException $error) {
            $this->emit($error->generateHttpResponse($this->psr17->createResponse()));
            return;
        }

        $requestId = Keys::randomId();
        $this->store->put("authorization:$requestId", [
            'request' => base64_encode(serialize($request)),
            'nonce' => $params['nonce'] ?? null,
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
        $sub = (string) ($form['sub'] ?? '');
        $email = (string) ($form['email'] ?? '');
        if (!preg_match(self::SUB, $sub) || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            Http::error(400, 'Not a valid member ID and email: go back and try again.');
            return;
        }
        // Used once: of two sign-ins with one request, only one gets it
        $pending = $this->store->take('authorization:' . ($form['request'] ?? ''));
        if ($pending === null) {
            Http::error(400, 'This sign-in has expired: start again from Next.');
            return;
        }

        $request = unserialize(base64_decode($pending['request']), ['allowed_classes' => [
            AuthorizationRequest::class, Client::class, Scope::class,
        ]]);
        $this->members->remember($sub, $email);
        $request->setUser(new Member($sub, $email));
        $request->setAuthorizationApproved(true);

        $this->authCodes->nonceForNewCode = $pending['nonce'];
        $this->emit($this->server()->completeAuthorizationRequest($request, $this->psr17->createResponse()));
    }

    // Exchanges a code for an ID token (spec §2.1, §2.2)
    private function token(): void
    {
        try {
            $response = $this->server()->respondToAccessTokenRequest($this->request(), $this->psr17->createResponse());
        } catch (OAuthServerException $error) {
            $response = $error->generateHttpResponse($this->psr17->createResponse());
        }
        $this->emit($response);
    }

    private function request(): \Psr\Http\Message\ServerRequestInterface
    {
        return (new ServerRequestCreator($this->psr17, $this->psr17, $this->psr17, $this->psr17))->fromGlobals();
    }

    private function emit(ResponseInterface $response): void
    {
        http_response_code($response->getStatusCode());
        foreach ($response->getHeaders() as $name => $values) {
            foreach ($values as $value) {
                header("$name: $value", false);
            }
        }
        header('Cache-Control: no-store');
        echo $response->getBody();
    }

    private function key(): array
    {
        return $this->store->signingKey('identity-provider');
    }

    // The key league encrypts its authorization codes with
    private function encryptionKey(): string
    {
        $this->store->putNew('code_encryption_key', base64_encode(random_bytes(32)), PHP_INT_MAX);
        return $this->store->fetch('code_encryption_key');
    }
}
