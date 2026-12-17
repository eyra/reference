<?php
// steverhoades/oauth2-openid-connect-server's ID token, with two changes for spec §2.2: the
// issuer is this provider's issuer (the library takes https:// and the request's host), and
// the token carries the authorization request's nonce.

declare(strict_types=1);

namespace Reference\IdentityProvider;

use Lcobucci\JWT\Builder;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\UserEntityInterface;
use OpenIDConnectServer\ClaimExtractor;
use OpenIDConnectServer\IdTokenResponse as OpenIdConnectIdTokenResponse;

final class IdTokenResponse extends OpenIdConnectIdTokenResponse
{
    public function __construct(
        Members $members,
        string $kid,
        private readonly string $issuer,
        private readonly AuthCodes $authCodes,
    ) {
        parent::__construct($members, new ClaimExtractor(), $kid);
    }

    protected function getBuilder(AccessTokenEntityInterface $accessToken, UserEntityInterface $userEntity): Builder
    {
        $builder = parent::getBuilder($accessToken, $userEntity)->issuedBy($this->issuer);
        $nonce = $this->authCodes->nonceOfUsedCode;
        return $nonce === null ? $builder : $builder->withClaim('nonce', $nonce);
    }
}
