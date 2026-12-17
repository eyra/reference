<?php
// Retries the webhook deliveries Next didn't answer with 204 (spec §4.4), in the background:
// a PHP request can't wait 24 hours. bin/serve starts it next to the web server.

declare(strict_types=1);

require __DIR__ . '/../bootstrap.php';

$sweptAt = 0;
while (true) {
    // A failed pass (a busy or full database, say) must not end the retries
    try {
        $surveyHost->retryWebhooks();
        if (time() - $sweptAt >= 60) {
            $store->sweep();
            $sweptAt = time();
        }
    } catch (Throwable $error) {
        error_log('[survey-host] webhook worker: ' . $error->getMessage());
        sleep(5);
    }
    usleep(200_000);
}
