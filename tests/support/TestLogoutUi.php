<?php

declare(strict_types=1);

namespace PhpSso\OAuthServer\Tests\Support;

use Laminas\Diactoros\Response\RedirectResponse;
use Laminas\Diactoros\Response\TextResponse;
use PhpSso\OAuthServer\Client\Client;
use PhpSso\OAuthServer\Logout\FrontchannelLogoutUi;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

final class TestLogoutUi implements FrontchannelLogoutUi
{
    /** @var array<string, string>|null the fields of the last confirmation screen */
    public ?array $confirmFields = null;

    public ?string $clientName = null;

    public ?string $endedSessionId = null;

    /** @var list<string>|null the frames of the last sign-out page that had any */
    public ?array $frameUrls = null;

    public function confirm(ServerRequestInterface $request, ?Client $client, array $fields): ResponseInterface
    {
        $this->confirmFields = $fields;
        $this->clientName = $client?->id();

        return new TextResponse('confirm logout', 200);
    }

    public function signedOut(ServerRequestInterface $request, ?string $redirectUri, ?string $endedSessionId): ResponseInterface
    {
        $this->endedSessionId = $endedSessionId;

        return $redirectUri === null ? new TextResponse('signed out', 200) : new RedirectResponse($redirectUri);
    }

    public function signedOutWithFrames(ServerRequestInterface $request, ?string $redirectUri, ?string $endedSessionId, array $frameUrls): ResponseInterface
    {
        $this->endedSessionId = $endedSessionId;
        $this->frameUrls = $frameUrls;

        return new TextResponse('signed out with frames', 200);
    }
}
