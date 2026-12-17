<?php
// Where league/oauth2-server finds clients, scopes and members, and keeps authorization codes.
// Clients come from the configuration; codes and members live in the store.

declare(strict_types=1);

namespace Reference\IdentityProvider;

use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\AuthCodeEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\RefreshTokenEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Entities\UserEntityInterface;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use OpenIDConnectServer\Repositories\IdentityProviderInterface;
use Reference\Common\Store;
use Reference\Config;

/** One client per Next environment, from NEXT_ENVIRONMENTS. */
final class Clients implements ClientRepositoryInterface
{
    public function __construct(private readonly Config $config)
    {
    }

    public function getClientEntity(string $clientIdentifier): ?ClientEntityInterface
    {
        $next = $this->config->nextByClientId($clientIdentifier);
        return $next === null ? null : new Client($next['client_id'], $next['redirect_uri']);
    }

    public function validateClient(string $clientIdentifier, ?string $clientSecret, ?string $grantType): bool
    {
        $next = $this->config->nextByClientId($clientIdentifier);
        return $next !== null
            && $grantType === 'authorization_code'
            && is_string($clientSecret)
            && hash_equals($next['client_secret'], $clientSecret);
    }
}

final class Scopes implements ScopeRepositoryInterface
{
    private const SUPPORTED = ['openid', 'email'];

    public function getScopeEntityByIdentifier(string $identifier): ?ScopeEntityInterface
    {
        return in_array($identifier, self::SUPPORTED, true) ? new Scope($identifier) : null;
    }

    public function finalizeScopes(
        array $scopes,
        string $grantType,
        ClientEntityInterface $clientEntity,
        ?string $userIdentifier = null,
        ?string $authCodeId = null,
    ): array {
        return $scopes;
    }
}

/**
 * Authorization codes, each used once (spec §2.1). The code itself is league's encrypted
 * payload; this keeps which codes are still unused, with the nonce of their authorization
 * request: league doesn't carry a nonce, and the ID token needs it (spec §2.2).
 */
final class AuthCodes implements AuthCodeRepositoryInterface
{
    // The nonce of the request being completed, and of the code being exchanged
    public ?string $nonceForNewCode = null;
    public ?string $nonceOfUsedCode = null;

    public function __construct(private readonly Store $store)
    {
    }

    public function getNewAuthCode(): AuthCodeEntityInterface
    {
        return new AuthCode();
    }

    public function persistNewAuthCode(AuthCodeEntityInterface $authCodeEntity): void
    {
        $this->store->put(
            'auth_code:' . $authCodeEntity->getIdentifier(),
            ['nonce' => $this->nonceForNewCode],
            $authCodeEntity->getExpiryDateTime()->getTimestamp(),
        );
    }

    public function revokeAuthCode(string $codeId): void
    {
        // Taken in isAuthCodeRevoked already
    }

    // league asks this once per exchange, before it issues anything: taking the code here
    // makes the check and the use one atomic step, so of concurrent exchanges only one succeeds.
    // A code whose exchange fails later, with a wrong verifier say, is used up too, which
    // RFC 6749 allows.
    public function isAuthCodeRevoked(string $codeId): bool
    {
        $code = $this->store->take("auth_code:$codeId");
        $this->nonceOfUsedCode = $code['nonce'] ?? null;
        return $code === null;
    }
}

/** Access tokens: Next doesn't use them (spec §2.3), so none are kept. */
final class AccessTokens implements AccessTokenRepositoryInterface
{
    public function getNewToken(ClientEntityInterface $clientEntity, array $scopes, ?string $userIdentifier = null): AccessTokenEntityInterface
    {
        $token = new AccessToken();
        $token->setClient($clientEntity);
        foreach ($scopes as $scope) {
            $token->addScope($scope);
        }
        if ($userIdentifier !== null) {
            $token->setUserIdentifier($userIdentifier);
        }
        return $token;
    }

    public function persistNewAccessToken(AccessTokenEntityInterface $accessTokenEntity): void
    {
    }

    public function revokeAccessToken(string $tokenId): void
    {
    }

    public function isAccessTokenRevoked(string $tokenId): bool
    {
        return false;
    }
}

/** No refresh tokens: Next uses only the ID token. */
final class RefreshTokens implements RefreshTokenRepositoryInterface
{
    public function getNewRefreshToken(): ?RefreshTokenEntityInterface
    {
        return null;
    }

    public function persistNewRefreshToken(RefreshTokenEntityInterface $refreshTokenEntity): void
    {
    }

    public function revokeRefreshToken(string $tokenId): void
    {
    }

    public function isRefreshTokenRevoked(string $tokenId): bool
    {
        return true;
    }
}

/** Members, by sub, with the email they signed in with. */
final class Members implements IdentityProviderInterface
{
    private const LIFETIME = 24 * 60 * 60;

    public function __construct(private readonly Store $store)
    {
    }

    public function remember(string $sub, string $email): void
    {
        $this->store->put("member:$sub", $email, time() + self::LIFETIME);
    }

    public function getUserEntityByIdentifier($identifier): UserEntityInterface
    {
        return new Member((string) $identifier, (string) $this->store->fetch("member:$identifier"));
    }
}
