<?php
// Result tokens (spec §4.1) and their delivery: by the webhook (spec §4.4) and by the
// participant's return (spec §4.3). Every delivery gets a token of its own, with a new jti.

declare(strict_types=1);

namespace Reference\SurveyHost;

use Firebase\JWT\JWT;
use Reference\Common\Http;
use Reference\Common\Keys;
use Reference\Common\Store;

final class Result
{
    private const TYP = 'questionnaire-result+jwt';
    private const LIFETIME = 5 * 60;
    // spec §4.4: retry with backoff for at least 24 hours, here 1 second doubling up to an hour
    private const RETRY_FOR = 24 * 60 * 60;
    private const FIRST_RETRY = 1.0;
    private const LONGEST_RETRY = 60 * 60.0;

    public function __construct(
        private readonly Store $store,
        private readonly string $issuer,
    ) {
    }

    /**
     * Posts the result to Next's webhook once; when Next doesn't answer 204, the webhook
     * worker (webhook-worker.php) retries it in the background.
     */
    public function sendWebhook(array $launch, array $next, string $status, ?string $reason): void
    {
        $next = ['issuer' => $next['issuer'], 'webhook_url' => $next['webhook_url']];
        $payload = ['launch' => $launch, 'next' => $next, 'status' => $status, 'reason' => $reason];
        if (!$this->post($payload)) {
            $this->store->addDelivery($payload, microtime(true) + self::FIRST_RETRY, self::FIRST_RETRY, time() + self::RETRY_FOR);
        }
    }

    /** Retries every delivery that is due; called by the webhook worker. */
    public function retryDue(): void
    {
        foreach ($this->store->dueDeliveries() as $delivery) {
            $delay = min($delivery['delay'] * 2, self::LONGEST_RETRY);
            if ($this->post($delivery['payload']) || time() >= $delivery['deadline']) {
                $this->store->removeDelivery($delivery['id']);
            } else {
                $this->store->rescheduleDelivery($delivery['id'], microtime(true) + $delay, $delay);
            }
        }
    }

    // One attempt, with a new token; true when Next answered 204
    private function post(array $payload): bool
    {
        $token = $this->token($payload['launch'], $payload['next'], $payload['status'], $payload['reason']);
        [$response] = Http::post($payload['next']['webhook_url'], 'application/jwt', $token);

        if ($response !== 204) {
            error_log("[survey-host] webhook answered $response");
        }
        return $response === 204;
    }

    /** return_url with a new result token as the query parameter result (spec §4.3). */
    public function returnUrl(array $launch, array $next, string $status, ?string $reason): string
    {
        // The query goes before any #fragment
        [$url, $fragment] = array_pad(explode('#', $launch['return_url'], 2), 2, null);
        $separator = str_contains($url, '?') ? '&' : '?';
        $url .= $separator . http_build_query(['result' => $this->token($launch, $next, $status, $reason)]);
        return $fragment === null ? $url : "$url#$fragment";
    }

    /** A new result token for a launch, from the claims of its launch token (spec §4.1). */
    public function token(array $launch, array $next, string $status, ?string $reason): string
    {
        $now = time();
        $claims = [
            'iss' => $this->issuer,
            'aud' => $next['issuer'],
            'sub' => $launch['sub'],
            'questionnaire_id' => $launch['questionnaire_id'],
            'launch' => $launch['jti'],
            'status' => $status,
            'jti' => Keys::randomId(),
            'iat' => $now,
            'exp' => $now + self::LIFETIME,
        ];
        if ($reason !== null) {
            $claims['reason'] = $reason;
        }
        $key = $this->store->signingKey('survey-host');
        return JWT::encode($claims, $key['private_pem'], 'RS256', $key['public_jwk']['kid'], ['typ' => self::TYP]);
    }
}
