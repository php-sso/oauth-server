<?php

declare(strict_types=1);

namespace PhpSso\OAuthServer\Tests\Support;

use Laminas\Diactoros\Response\TextResponse;
use PhpSso\OAuthServer\Client\Client;
use PhpSso\OAuthServer\Logout\LogoutUi;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

/** A logout page that knows nothing about front-channel logout. */
final class PlainLogoutUi implements LogoutUi
{
    public function confirm(ServerRequestInterface $request, ?Client $client, array $fields): ResponseInterface
    {
        return new TextResponse('confirm logout', 200);
    }

    public function signedOut(ServerRequestInterface $request, ?string $redirectUri, ?string $endedSessionId): ResponseInterface
    {
        return new TextResponse('plain signed out', 200);
    }
}
