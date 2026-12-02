<?php

declare(strict_types=1);

namespace FoxLogin\Tests;

use FoxLogin\FoxLoginAdmin;
use FoxLogin\FoxLoginError;
use PHPUnit\Framework\TestCase;

final class FoxLoginAdminTest extends TestCase
{
    public function testSendsTheApiKeyAndMapsA409(): void
    {
        $http = new MockHttp();
        $http->queue(201, Fixtures::user());
        $http->queue(409, ['error' => ['code' => 'email_exists', 'message' => 'exists', 'details' => ['user_id' => 'usr_eu_9']]]);

        $admin = new FoxLoginAdmin(['apiKey' => 'fk_live_x', 'httpClient' => $http->client, 'baseUrl' => 'https://api.test']);

        $user = $admin->createUser('app_1', ['email' => 'a@b.com', 'country' => 'DE']);
        self::assertSame('usr_eu_1', $user->id);
        self::assertSame('Bearer fk_live_x', $http->lastRequest()->getHeaderLine('Authorization'));

        try {
            $admin->createUser('app_1', ['email' => 'dup@b.com', 'country' => 'DE']);
            self::fail('Expected a FoxLoginError.');
        } catch (FoxLoginError $e) {
            self::assertSame('email_exists', $e->getErrorCode());
            self::assertSame('usr_eu_9', $e->getDetails()['user_id']);
        }
    }

    public function testRejectsANonTenantApiKey(): void
    {
        $this->expectException(FoxLoginError::class);
        new FoxLoginAdmin(['apiKey' => 'pk_live_eu_x']);
    }
}
