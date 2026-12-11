<?php
// The survey host: the launch URL (spec §3), a questionnaire of two questions, and its
// result keys (spec §1.5). See README.md beside it.
//
// A verified launch goes, in this order (spec §3.4):
// - to unavailable (reason closed) for a questionnaire that is closed;
// - to completed for a member who already finished this questionnaire here;
// - otherwise to the questionnaire, at the host's own URL without the launch token.
//
// The participant then submits the questionnaire (completed), stops for now (incomplete) or
// is screened out (unavailable, reason screenout). Each result goes to Next's webhook first
// and then back with the participant.

declare(strict_types=1);

namespace Reference\SurveyHost;

use Reference\Common\Http;
use Reference\Common\Keys;
use Reference\Common\Store;
use Reference\Config;

final class SurveyHost
{
    private const SESSION_LIFETIME = 2 * 60 * 60;
    private const FINISHED_LIFETIME = 365 * 24 * 60 * 60;
    private const COOKIE = 'questionnaire_session';
    private const ANSWERS = [
        'complete' => ['completed', null],
        'stop' => ['incomplete', null],
        'screenout' => ['unavailable', 'screenout'],
    ];

    private readonly Launch $launch;
    private readonly Result $result;

    public function __construct(
        private readonly Config $config,
        private readonly Store $store,
        private readonly string $url, // this host's base URL: its audience and issuer
        private readonly string $basePath, // its path, e.g. /php/survey
    ) {
        $this->launch = new Launch($config, $store, $url);
        $this->result = new Result($store, $url);
    }

    public function handle(string $method, string $path): void
    {
        if (preg_match('{\A/questionnaire/([A-Za-z0-9_-]+)\z}', $path, $match)) {
            match ($method) {
                'GET' => $this->show($match[1]),
                'POST' => $this->answer($match[1], $_POST['action'] ?? null),
                default => Http::error(405, 'Method not allowed'),
            };
            return;
        }

        match ([$method, $path]) {
            ['GET', '/launch'] => $this->start($_GET['launch_token'] ?? null),
            ['GET', '/.well-known/jwks.json'] => Http::json(200, ['keys' => [$this->store->signingKey('survey-host')['public_jwk']]]),
            default => Http::error(404, 'Not found'),
        };
    }

    private function start(mixed $token): void
    {
        $verified = $this->launch->verify($token);
        if (is_string($verified)) {
            // An unverified token's return_url can't be trusted: no redirect (spec §3.3)
            Http::error(400, "This launch is not valid ($verified).");
            return;
        }

        [$launch, $next] = $verified;
        if (in_array($launch['questionnaire_id'], $this->config->closed, true)) {
            $this->finish($launch, $next, 'unavailable', 'closed');
        } elseif ($this->store->fetch($this->finishedKey($launch)) !== null) {
            $this->finish($launch, $next, 'completed', null);
        } else {
            $this->open($launch, $next);
        }
    }

    // Takes the launch token out of the address bar. The questionnaire's URL alone isn't
    // enough to answer it: the browser that launched gets a secret in an HttpOnly, SameSite
    // cookie for that URL, and only with it can the questionnaire be seen and answered.
    private function open(array $launch, array $next): void
    {
        $id = Keys::randomId();
        $secret = Keys::randomId();
        $expiresAt = time() + self::SESSION_LIFETIME;
        $this->store->put("session:$id", ['secret' => $secret, 'launch' => $launch, 'issuer' => $next['issuer']], $expiresAt);

        $path = "$this->basePath/questionnaire/$id";
        setcookie(self::COOKIE, $secret, [
            'expires' => $expiresAt,
            'path' => $path,
            'secure' => str_starts_with($this->url, 'https://'),
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
        Http::redirect($path);
    }

    private function show(string $id): void
    {
        $session = $this->session($id);
        if (is_string($session)) {
            $this->sessionError($session);
            return;
        }

        $action = Http::escape("$this->basePath/questionnaire/$id");
        $title = 'Questionnaire ' . $session['launch']['questionnaire_id'];
        Http::html(200, $title, <<<HTML
            <form method="post" action="$action" data-testid="questionnaire">
              <fieldset>
                <legend>How often do you read a newspaper?</legend>
                <label><input type="radio" name="newspaper" value="daily"> Daily</label>
                <label><input type="radio" name="newspaper" value="weekly"> Weekly</label>
                <label><input type="radio" name="newspaper" value="never"> Never</label>
              </fieldset>
              <fieldset>
                <legend>How many people live in your household?</legend>
                <input type="number" name="household" min="1">
              </fieldset>
              <p>
                <button name="action" value="complete" data-testid="complete">Submit</button>
                <button name="action" value="stop" data-testid="stop">Stop for now</button>
                <button name="action" value="screenout" data-testid="screenout">Screen me out</button>
              </p>
            </form>
            HTML);
    }

    private function answer(string $id, mixed $action): void
    {
        if (!is_string($action) || !isset(self::ANSWERS[$action])) {
            Http::error(400, 'Unknown answer.');
            return;
        }

        $session = $this->session($id);
        if (is_string($session)) {
            $this->sessionError($session);
            return;
        }
        $next = $this->config->nextByIssuer($session['issuer']);
        if ($next === null) {
            Http::error(400, 'This Next environment is no longer served here.');
            return;
        }
        // Answered once: of two answers at the same time, only one takes the session
        if ($this->store->take("session:$id") === null) {
            $this->sessionError('ended');
            return;
        }

        [$status, $reason] = self::ANSWERS[$action];
        $this->finish($session['launch'], $next, $status, $reason);
    }

    // The session, for the browser that holds its cookie; else 'ended' or 'other browser'
    private function session(string $id): array|string
    {
        $session = $this->store->fetch("session:$id");
        if ($session === null) {
            return 'ended';
        }
        $given = $_COOKIE[self::COOKIE] ?? null;
        return is_string($given) && hash_equals($session['secret'], $given) ? $session : 'other browser';
    }

    private function sessionError(string $reason): void
    {
        $reason === 'ended'
            ? Http::error(404, 'This questionnaire session has ended.')
            : Http::error(403, 'Open this questionnaire in the browser that started it.');
    }

    private function finish(array $launch, array $next, string $status, ?string $reason): void
    {
        if ($status === 'completed') {
            $this->store->put($this->finishedKey($launch), true, time() + self::FINISHED_LIFETIME);
        }
        $this->result->sendWebhook($launch, $next, $status, $reason);
        Http::redirect($this->result->returnUrl($launch, $next, $status, $reason));
    }

    private function finishedKey(array $launch): string
    {
        return 'finished:' . json_encode([$launch['sub'], $launch['questionnaire_id']]);
    }

    /** Retries webhook deliveries that are due; called by webhook-worker.php. */
    public function retryWebhooks(): void
    {
        $this->result->retryDue();
    }
}
