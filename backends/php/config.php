<?php
// Configuration, from environment variables. See README.md for each one.

declare(strict_types=1);

namespace Reference;

final class Config
{
    /**
     * @param string $publicUrl   This server's base URL as browsers and Next reach it
     * @param array  $nexts       The Next environments served, each with its issuer, the client
     *                            registration at the sign-in and its result webhook URL
     * @param array  $closed      Questionnaire IDs that are closed: a launch returns unavailable
     */
    public function __construct(
        public readonly string $publicUrl,
        public readonly array $nexts,
        public readonly array $closed,
        public readonly string $dataDir,
    ) {
    }

    public static function fromEnvironment(): self
    {
        $nexts = json_decode(getenv('NEXT_ENVIRONMENTS') ?: '[]', true, 8, JSON_THROW_ON_ERROR);
        if (!is_array($nexts) || !array_is_list($nexts)) {
            throw new \RuntimeException('NEXT_ENVIRONMENTS: a JSON list of Next environments');
        }
        foreach ($nexts as &$next) {
            foreach (['issuer', 'client_id', 'client_secret', 'redirect_uri'] as $field) {
                if (!is_string($next[$field] ?? null) || $next[$field] === '') {
                    throw new \RuntimeException("NEXT_ENVIRONMENTS: every Next needs a $field");
                }
            }
            $next['issuer'] = rtrim($next['issuer'], '/');
            $next['webhook_url'] ??= $next['issuer'] . '/api/alliance/results';
        }
        unset($next);
        // A launch picks its Next by issuer, a token request by client ID: both must be unique
        foreach (['issuer', 'client_id'] as $field) {
            $values = array_column($nexts, $field);
            if (count($values) !== count(array_unique($values))) {
                throw new \RuntimeException("NEXT_ENVIRONMENTS: two Nexts with the same $field");
            }
        }

        return new self(
            publicUrl: rtrim(getenv('PUBLIC_URL') ?: 'http://localhost:8080', '/'),
            nexts: $nexts,
            closed: array_values(array_filter(explode(',', getenv('CLOSED_QUESTIONNAIRES') ?: 'closed'))),
            dataDir: getenv('DATA_DIR') ?: __DIR__ . '/data',
        );
    }

    /** The Next environment with this issuer, or null. */
    public function nextByIssuer(mixed $issuer): ?array
    {
        foreach ($this->nexts as $next) {
            if ($next['issuer'] === $issuer) {
                return $next;
            }
        }
        return null;
    }

    /** The Next environment with this client ID at the sign-in, or null. */
    public function nextByClientId(mixed $clientId): ?array
    {
        foreach ($this->nexts as $next) {
            if ($next['client_id'] === $clientId) {
                return $next;
            }
        }
        return null;
    }
}
