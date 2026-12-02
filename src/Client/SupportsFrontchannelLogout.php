<?php

declare(strict_types=1);

namespace PhpSso\OAuthServer\Client;

/**
 * Implement this on your {@see Client}, next to {@see SupportsLogout}, to be told about logout through the person's
 * browser (OpenID Connect Front-Channel Logout 1.0). Clients that do not implement it are never put in a logout page.
 */
interface SupportsFrontchannelLogout
{
    /** The URL the sign-out page loads in a hidden frame, or null for a client that does not want to be told. */
    public function frontchannelLogoutUri(): ?string;

    /** Whether the client wants `iss` and `sid` added to that URL, so it can tell which of its sessions to end. */
    public function frontchannelLogoutSessionRequired(): bool;
}
