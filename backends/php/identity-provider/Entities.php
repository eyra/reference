<?php
// The entities league/oauth2-server works with. Its traits do the work; these classes only
// say which ones a client, a scope, a code, a token and a member are.

declare(strict_types=1);

namespace Reference\IdentityProvider;

use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\AuthCodeEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Entities\Traits\AccessTokenTrait;
use League\OAuth2\Server\Entities\Traits\AuthCodeTrait;
use League\OAuth2\Server\Entities\Traits\ClientTrait;
use League\OAuth2\Server\Entities\Traits\EntityTrait;
use League\OAuth2\Server\Entities\Traits\ScopeTrait;
use League\OAuth2\Server\Entities\Traits\TokenEntityTrait;
use League\OAuth2\Server\Entities\UserEntityInterface;
use OpenIDConnectServer\Entities\ClaimSetInterface;

/** Next, one client per Next environment, with its one redirect URI (spec §2.1). */
final class Client implements ClientEntityInterface
{
    use ClientTrait;
    use EntityTrait;

    public function __construct(string $identifier, string $redirectUri)
    {
        $this->identifier = $identifier;
        $this->name = 'Next';
        $this->redirectUri = $redirectUri;
        $this->isConfidential = true;
    }
}

final class Scope implements ScopeEntityInterface
{
    use EntityTrait;
    use ScopeTrait;

    public function __construct(string $identifier)
    {
        $this->identifier = $identifier;
    }
}

final class AuthCode implements AuthCodeEntityInterface
{
    use AuthCodeTrait;
    use EntityTrait;
    use TokenEntityTrait;
}

final class AccessToken implements AccessTokenEntityInterface
{
    use AccessTokenTrait;
    use EntityTrait;
    use TokenEntityTrait;
}

/** A member: their sub, and the claims of the ID token (spec §2.2). */
final class Member implements UserEntityInterface, ClaimSetInterface
{
    use EntityTrait;

    public function __construct(string $sub, private readonly string $email)
    {
        $this->identifier = $sub;
    }

    public function getClaims(): array
    {
        // A real provider says true only for an address it verified
        return ['email' => $this->email, 'email_verified' => true];
    }
}
