<?php

declare(strict_types=1);

namespace PhpSso\OAuthServer\Logout;

use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Implement this on your {@see LogoutUi} to take part in front-channel logout. When it does, the end-session endpoint
 * calls {@see self::signedOutWithFrames()} instead of {@see LogoutUi::signedOut()} whenever a client wants to be told,
 * and discovery advertises `frontchannel_logout_supported`.
 */
interface FrontchannelLogoutUi extends LogoutUi
{
    /**
     * Same as {@see LogoutUi::signedOut()}, but first load every URL of `$frameUrls` in a hidden iframe, so the
     * clients can end their own sessions with the browser's cookies. Redirect to `$redirectUri` (when it is not null)
     * only once the frames had a moment to load, with a short timeout in case one never does.
     *
     * Your page must allow the frames: the `frame-src` of its Content-Security-Policy has to name the clients' origins,
     * and the frames must not be sandboxed (they need their cookies). Answer with `Cache-Control: no-store`.
     *
     * @param list<string> $frameUrls
     */
    public function signedOutWithFrames(ServerRequestInterface $request, ?string $redirectUri, ?string $endedSessionId, array $frameUrls): ResponseInterface;
}
