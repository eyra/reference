<?php
// Retries the webhook deliveries Next didn't answer with 204 (spec §4.4), in the background:
// a PHP request can't wait 24 hours. bin/serve starts it next to the web server.

declare(strict_types=1);

require __DIR__ . '/../bootstrap.php';

while (true) {
    $surveyHost->retryWebhooks();
    $store->sweep();
    usleep(200_000);
}
