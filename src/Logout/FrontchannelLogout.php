<?php

declare(strict_types=1);

namespace PhpSso\OAuthServer\Logout;

use PhpSso\OAuthServer\Client\ClientRepository;
use PhpSso\OAuthServer\Client\SupportsFrontchannelLogout;
use PhpSso\OAuthServer\Config\ServerConfig;

/**
 * OpenID Connect Front-Channel Logout 1.0: works out which URLs the sign-out page has to load in hidden frames, one per
 * client that took part in the session and registered a front-channel logout URI.
 *
 * Nothing is sent from here: the browser makes the requests, so this only builds the URLs.
 */
final readonly class FrontchannelLogout
{
    public function __construct(
        private ServerConfig $config,
        private ClientRepository $clients,
        private SessionRegistry $sessions,
    ) {
    }

    /** @return list<string> */
    public function frameUrls(string $sessionId): array
    {
        $urls = [];
        foreach ($this->sessions->clientsOf($sessionId) as $clientId) {
            $client = $this->clients->find($clientId);
            $uri = $client instanceof SupportsFrontchannelLogout ? $client->frontchannelLogoutUri() : null;
            if (!$client instanceof SupportsFrontchannelLogout || $uri === null) {
                continue;
            }
            $urls[] = $client->frontchannelLogoutSessionRequired()
                ? $uri . (str_contains($uri, '?') ? '&' : '?') . http_build_query(['iss' => $this->config->issuer, 'sid' => $sessionId], '', '&', PHP_QUERY_RFC3986)
                : $uri;
        }

        return $urls;
    }
}
