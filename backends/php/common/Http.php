<?php
// Responses and an HTTP client, with plain PHP.

declare(strict_types=1);

namespace Reference\Common;

final class Http
{
    public static function html(int $status, string $title, string $body): void
    {
        http_response_code($status);
        header('Content-Type: text/html; charset=utf-8');
        header('Cache-Control: no-store');
        header('Referrer-Policy: no-referrer');
        $title = self::escape($title);
        echo <<<HTML
            <!DOCTYPE html>
            <html lang="en">
            <head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
            <title>$title · Reference</title></head>
            <body style="font-family: sans-serif; max-width: 36rem; margin: 2rem auto; padding: 0 1rem;">
            <h1>$title</h1>
            $body
            </body>
            </html>
            HTML;
    }

    public static function error(int $status, string $message): void
    {
        self::html($status, 'Something went wrong', '<p data-testid="error">' . self::escape($message) . '</p>');
    }

    public static function json(int $status, array $data): void
    {
        http_response_code($status);
        header('Content-Type: application/json');
        header('Cache-Control: no-store');
        echo json_encode($data, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    }

    public static function redirect(string $url): void
    {
        http_response_code(303);
        header('Location: ' . $url);
        header('Cache-Control: no-store');
        header('Referrer-Policy: no-referrer');
    }

    public static function escape(string $text): string
    {
        return htmlspecialchars($text, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    }

    /** GET $url; returns [status, body], status 0 when there was no answer. */
    public static function get(string $url, int $timeout = 5): array
    {
        return self::request('GET', $url, [], null, $timeout);
    }

    /** POST $body to $url; returns [status, body], status 0 when there was no answer. */
    public static function post(string $url, string $contentType, string $body, int $timeout = 10): array
    {
        return self::request('POST', $url, ["Content-Type: $contentType"], $body, $timeout);
    }

    private static function request(string $method, string $url, array $headers, ?string $body, int $timeout): array
    {
        $context = stream_context_create(['http' => [
            'method' => $method,
            'header' => $headers,
            'content' => $body ?? '',
            'timeout' => $timeout,
            'ignore_errors' => true, // also read the body of a 4xx or 5xx
            'follow_location' => 0,
        ]]);

        $response = @file_get_contents($url, false, $context);
        $statusLine = http_get_last_response_headers()[0] ?? '';
        if ($response === false || !preg_match('{^HTTP/\S+ (\d{3})}', $statusLine, $match)) {
            return [0, ''];
        }
        return [(int) $match[1], $response];
    }
}
