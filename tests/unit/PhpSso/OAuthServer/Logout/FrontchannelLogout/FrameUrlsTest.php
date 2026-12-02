<?php

declare(strict_types=1);

namespace PhpSso\OAuthServer\Tests\Unit\Logout\FrontchannelLogout;

use PHPUnit\Framework\Attributes\CoversMethod;
use PHPUnit\Framework\TestCase;
use PhpSso\OAuthServer\Grant\GrantType;
use PhpSso\OAuthServer\Logout\FrontchannelLogout;
use PhpSso\OAuthServer\Tests\Support\TestClient;
use PhpSso\OAuthServer\Tests\Support\TestServer;

#[CoversMethod(FrontchannelLogout::class, 'frameUrls')]
final class FrameUrlsTest extends TestCase
{
    private TestServer $t;

    protected function setUp(): void
    {
        $this->t = new TestServer();
    }

    public function testItReturnsTheUriOfEveryClientInTheSessionThatRegisteredOne(): void
    {
        // Arrange
        $this->addClient('a', 'https://a.example/logout');
        $this->addClient('b', 'https://b.example/logout');
        $this->addClient('c', null);
        foreach (['a', 'b', 'c', 'web'] as $id) {
            $this->t->sessions->register('session-1', $id);
        }

        // Act
        $urls = $this->frameUrls('session-1');

        // Assert
        self::assertSame(['https://a.example/logout', 'https://b.example/logout'], $urls);
    }

    public function testItAddsTheIssuerAndSessionWhenTheClientAsksForThem(): void
    {
        // Arrange
        $this->addClient('a', 'https://a.example/logout?tenant=1', sessionRequired: true);
        $this->t->sessions->register('session-1', 'a');

        // Act
        $urls = $this->frameUrls('session-1');

        // Assert
        self::assertSame(['https://a.example/logout?tenant=1&iss=https%3A%2F%2Fsso.example.com&sid=session-1'], $urls);
    }

    public function testItIgnoresClientsOfOtherSessions(): void
    {
        // Arrange
        $this->addClient('a', 'https://a.example/logout');
        $this->t->sessions->register('session-2', 'a');

        // Act
        $urls = $this->frameUrls('session-1');

        // Assert
        self::assertSame([], $urls);
    }

    private function addClient(string $id, ?string $uri, bool $sessionRequired = false): void
    {
        $this->t->clients->add(new TestClient($id, [TestServer::REDIRECT], false, [GrantType::AuthorizationCode], ['openid'], null, null, [], $uri, $sessionRequired));
    }

    /** @return list<string> */
    private function frameUrls(string $sessionId): array
    {
        return (new FrontchannelLogout($this->t->config, $this->t->clients, $this->t->sessions))->frameUrls($sessionId);
    }
}
