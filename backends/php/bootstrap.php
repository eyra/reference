<?php
// Loads the code and the configuration, and builds both parts. Each part has its own path
// on this server and its own signing key; they share only the configuration and the store.

declare(strict_types=1);

// The libraries, installed by `composer install`
require_once __DIR__ . '/vendor/autoload.php';

require_once __DIR__ . '/config.php';
require_once __DIR__ . '/common/Http.php';
require_once __DIR__ . '/common/Keys.php';
require_once __DIR__ . '/common/Store.php';
require_once __DIR__ . '/identity-provider/Entities.php';
require_once __DIR__ . '/identity-provider/Repositories.php';
require_once __DIR__ . '/identity-provider/IdTokenResponse.php';
require_once __DIR__ . '/identity-provider/IdentityProvider.php';
require_once __DIR__ . '/survey-host/Launch.php';
require_once __DIR__ . '/survey-host/Result.php';
require_once __DIR__ . '/survey-host/SurveyHost.php';

use Reference\Common\Store;
use Reference\Config;
use Reference\IdentityProvider\IdentityProvider;
use Reference\SurveyHost\SurveyHost;

const IDENTITY_PROVIDER_PATH = '/php/idp';
const SURVEY_HOST_PATH = '/php/survey';

$config = Config::fromEnvironment();
if (!is_dir($config->dataDir)) {
    mkdir($config->dataDir, 0700, true);
}
$store = new Store($config->dataDir . '/reference.sqlite');

$identityProvider = new IdentityProvider($config, $store, $config->publicUrl . IDENTITY_PROVIDER_PATH, IDENTITY_PROVIDER_PATH);
$surveyHost = new SurveyHost($config, $store, $config->publicUrl . SURVEY_HOST_PATH, SURVEY_HOST_PATH);
