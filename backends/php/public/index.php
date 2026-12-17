<?php
// The one entry point: sends each request to the identity provider or the survey host by
// its path. Run it with PHP's built-in server (bin/serve) or behind any web server that
// sends every request here.

declare(strict_types=1);

require __DIR__ . '/../bootstrap.php';

use Reference\Common\Http;

$method = $_SERVER['REQUEST_METHOD'];
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH) ?: '/';

foreach ([IDENTITY_PROVIDER_PATH => $identityProvider, SURVEY_HOST_PATH => $surveyHost] as $prefix => $part) {
    if ($path === $prefix || str_starts_with($path, "$prefix/")) {
        $part->handle($method, substr($path, strlen($prefix)) ?: '/');
        return;
    }
}

if ($path === '/' || $path === '/php') {
    $idp = Http::escape($config->publicUrl . IDENTITY_PROVIDER_PATH);
    $host = Http::escape($config->publicUrl . SURVEY_HOST_PATH);
    Http::html(200, 'Reference identity provider and survey host (PHP)', <<<HTML
        <p>A reference implementation of the specification for identity providers and survey hosts
        of Next, with fake data, for development and testing only.</p>
        <ul>
          <li>Identity provider: <code>$idp</code>
            (<a href="$idp/.well-known/openid-configuration">discovery</a>)</li>
          <li>Survey host: <code>$host</code>, launch URL <code>$host/launch</code>
            (<a href="$host/.well-known/jwks.json">result keys</a>)</li>
        </ul>
        HTML);
    return;
}

Http::error(404, 'Not found');
