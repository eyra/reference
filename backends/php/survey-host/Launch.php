<?php
// Checks a launch token from Next by the rules of spec §3.3, in their order:
//
// 1. the header: ES256 or RS256, typ questionnaire-launch+jwt, keys never from the header;
// 2. the signature, against Next's key set, fetched from the issuer this host was configured
//    with — never from a URL built from the token — by the caching rules of spec §1.5;
// 3. iss is Next's issuer, aud is this host's audience;
// 4. exp has not passed, with 30 seconds of clock skew;
// 5. jti has not been used before.

declare(strict_types=1);

namespace Reference\SurveyHost;

use Reference\Common\Http;
use Reference\Common\Jwt;
use Reference\Common\Store;
use Reference\Config;

final class Launch
{
    private const TYP = 'questionnaire-launch+jwt';
    private const SKEW = 30;
    // spec §1.5
    private const MAX_AGE = 5 * 60;
    private const MAX_USABLE = 15 * 60;
    private const REFETCH_AFTER = 60;
    // Longer than a fetch may take (Http::get's 5 seconds), so waiters see its outcome
    private const WAIT_FOR_FETCH = 8.0;

    public function __construct(
        private readonly Config $config,
        private readonly Store $store,
        private readonly string $audience,
    ) {
    }

    /**
     * Returns [the token's claims, the Next environment it came from], or a string that
     * says which check failed.
     */
    public function verify(mixed $token): array|string
    {
        if (!is_string($token) || $token === '') {
            return 'no launch token';
        }

        $header = Jwt::header($token, self::TYP);
        if ($header === null) {
            return 'header';
        }

        // This host may serve several Next environments (spec §1.3). The unverified iss only
        // picks one of the issuers it was configured with; the key set's URL comes from that
        // configuration, never from the token.
        $next = $this->config->nextByIssuer(Jwt::unverifiedClaims($token)['iss'] ?? null);
        if ($next === null) {
            return 'issuer';
        }

        $jwk = $this->nextKey($next['issuer'], $header['kid']);
        $claims = $jwk === null ? null : Jwt::verify($token, $jwk);
        if ($claims === null) {
            return 'signature';
        }

        if (($claims['iss'] ?? null) !== $next['issuer'] || ($claims['aud'] ?? null) !== $this->audience) {
            return 'issuer or audience';
        }
        foreach (['sub', 'questionnaire_id', 'return_url', 'jti'] as $claim) {
            if (!is_string($claims[$claim] ?? null)) {
                return "missing $claim";
            }
        }
        if (!is_int($claims['exp'] ?? null) || $claims['exp'] + self::SKEW <= time()) {
            return 'expired';
        }

        // Keeps the token ID until the token can no longer be valid
        if (!$this->store->putNew('launch_jti:' . $claims['jti'], true, $claims['exp'] + self::SKEW)) {
            return 'used before';
        }

        return [$claims, $next];
    }

    // A key from a set fetched less than 5 minutes ago is used as it is. Otherwise the set is
    // fetched again, at most once a minute, by one request while any other waits for it; and a
    // key from a set fetched less than 15 minutes ago is used.
    private function nextKey(string $issuer, string $kid): ?array
    {
        $key = $this->cachedKey($issuer, $kid, self::MAX_AGE);
        if ($key !== null) {
            return $key;
        }

        $claimedAt = $this->claimFetch($issuer);
        if ($claimedAt !== null) {
            $this->fetch($issuer, $claimedAt);
        } else {
            $this->awaitFetch($issuer);
        }

        return $this->cachedKey($issuer, $kid, self::MAX_USABLE);
    }

    private function cachedKey(string $issuer, string $kid, int $maxAge): ?array
    {
        $set = $this->store->fetch("next_keys:$issuer");
        if ($set === null || time() - $set['fetched_at'] >= $maxAge) {
            return null;
        }
        foreach ($set['keys'] as $key) {
            if (is_array($key) && ($key['kid'] ?? null) === $kid) {
                return $key;
            }
        }
        return null;
    }

    // Atomic, so of concurrent launches only one fetches: the first to claim this minute.
    // Returns the claim's time, or null when another launch claimed the fetch.
    private function claimFetch(string $issuer): ?float
    {
        return $this->store->transaction(function () use ($issuer) {
            $claim = $this->store->fetch("next_keys_claim:$issuer");
            if ($claim !== null && $claim['claimed_at'] > microtime(true) - self::REFETCH_AFTER) {
                return null;
            }
            $claimedAt = microtime(true);
            $this->store->put("next_keys_claim:$issuer", ['claimed_at' => $claimedAt, 'fetching' => true], PHP_INT_MAX);
            return $claimedAt;
        });
    }

    // A failed fetch keeps the keys and the time of the last good one
    private function fetch(string $issuer, float $claimedAt): void
    {
        try {
            [$status, $body] = Http::get("$issuer/.well-known/jwks.json");
            $set = $status === 200 ? json_decode($body, true) : null;
            if (is_array($set) && is_array($set['keys'] ?? null)) {
                $this->store->put("next_keys:$issuer", ['keys' => $set['keys'], 'fetched_at' => time()], PHP_INT_MAX);
            }
        } finally {
            // Done, unless a newer claim took over meanwhile
            $this->store->transaction(function () use ($issuer, $claimedAt) {
                if (($this->store->fetch("next_keys_claim:$issuer")['claimed_at'] ?? null) === $claimedAt) {
                    $this->store->put("next_keys_claim:$issuer", ['claimed_at' => $claimedAt, 'fetching' => false], PHP_INT_MAX);
                }
            });
        }
    }

    private function awaitFetch(string $issuer): void
    {
        $until = microtime(true) + self::WAIT_FOR_FETCH;
        while (microtime(true) < $until && ($this->store->fetch("next_keys_claim:$issuer")['fetching'] ?? false)) {
            usleep(25_000);
        }
    }
}
