<?php

declare(strict_types=1);

namespace FoxLogin\Tests;

use FoxLogin\FoxLoginAdmin;
use FoxLogin\FoxLoginError;
use PHPUnit\Framework\Attributes\DataProvider;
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

    public function testAcceptsASecretKeyAndSendsItAsBearer(): void
    {
        $http = new MockHttp();
        $http->queue(200, Fixtures::user());
        $http->queue(200, Fixtures::user());

        $admin = new FoxLoginAdmin(['apiKey' => 'sk_live_eu_x', 'httpClient' => $http->client, 'baseUrl' => 'https://api.test']);
        self::assertSame('usr_eu_1', $admin->getUser('app_1', 'usr_eu_1')->id);
        self::assertSame('Bearer sk_live_eu_x', $http->lastRequest()->getHeaderLine('Authorization'));

        $alias = new FoxLoginAdmin(['secretKey' => 'sk_live_eu_y', 'httpClient' => $http->client, 'baseUrl' => 'https://api.test']);
        $alias->getUser('app_1', 'usr_eu_1');
        self::assertSame('Bearer sk_live_eu_y', $http->lastRequest()->getHeaderLine('Authorization'));
    }

    /**
     * @return array<string, array{0: array<string, string>}>
     */
    public static function invalidKeys(): array
    {
        return [
            'publishable key' => [['apiKey' => 'pk_live_eu_x']],
            'publishable key as secretKey' => [['secretKey' => 'pk_live_eu_x']],
            'no key' => [[]],
        ];
    }

    /**
     * @param array<string, string> $options
     */
    #[DataProvider('invalidKeys')]
    public function testRejectsKeysThatAreNotSecretOrOrganizationKeys(array $options): void
    {
        try {
            new FoxLoginAdmin($options);
            self::fail('Expected a FoxLoginError.');
        } catch (FoxLoginError $e) {
            self::assertSame('invalid_api_key', $e->getErrorCode());
            self::assertSame('Use a secret key (sk_live_…) or an organization API key (fk_live_…).', $e->getMessage());
        }
    }
}
