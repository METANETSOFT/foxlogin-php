<?php

declare(strict_types=1);

namespace FoxLogin\Tests;

use FoxLogin\FoxLoginAdmin;
use FoxLogin\Invitation;
use FoxLogin\SessionClaims;
use FoxLogin\User;
use PHPUnit\Framework\TestCase;

/** Label values are a string or a list of strings, wherever labels appear. */
final class LabelsTest extends TestCase
{
    private const LISTS = ['store' => 'kadikoy', 'roles' => ['owner', 'staff'], 'none' => []];
    private const PLAIN = ['store' => 'kadikoy'];

    /**
     * @param array<string, mixed> $labels
     * @return array<string, mixed>
     */
    private static function invitation(array $labels): array
    {
        return ['id' => 'inv_tr_1', 'region' => 'TR', 'email' => 'ayse@anka.com.tr', 'country' => 'TR', 'name' => null, 'labels' => $labels, 'status' => 'pending'];
    }

    /**
     * @param array<string, mixed> $labels
     * @return array<string, mixed>
     */
    private static function claims(array $labels): array
    {
        return ['iss' => 'https://api.foxlogin.app', 'sub' => 'usr_eu_1', 'rgn' => 'EU', 'app' => 'app_1', 'sid' => 'ses_1', 'labels' => $labels, 'iat' => 1, 'exp' => 2];
    }

    /**
     * The JSON the server sends, decoded the way the SDK decodes it.
     *
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    private static function wire(array $data): array
    {
        return json_decode(json_encode($data, JSON_THROW_ON_ERROR), true, 512, JSON_THROW_ON_ERROR);
    }

    public function testAListValuedLabelDecodesOnAUserAnInvitationAndTokenClaims(): void
    {
        $user = User::fromArray(self::wire(['labels' => self::LISTS] + Fixtures::user()));
        $invitation = Invitation::fromArray(self::wire(self::invitation(self::LISTS)));
        $claims = SessionClaims::fromArray(self::wire(self::claims(self::LISTS)));
        foreach ([$user->labels, $invitation->labels, $claims->labels] as $labels) {
            self::assertSame(self::LISTS, $labels);
            self::assertSame(['owner', 'staff'], $labels['roles']);
            self::assertSame('kadikoy', $labels['store']);
        }
        self::assertSame(self::LISTS, $user->toArray()['labels']);
    }

    public function testAStringValuedLabelStillDecodes(): void
    {
        self::assertSame(self::PLAIN, User::fromArray(self::wire(['labels' => self::PLAIN] + Fixtures::user()))->labels);
        self::assertSame(self::PLAIN, Invitation::fromArray(self::wire(self::invitation(self::PLAIN)))->labels);
        self::assertSame(self::PLAIN, SessionClaims::fromArray(self::wire(self::claims(self::PLAIN)))->labels);
    }

    public function testTheManagementApiSendsBothShapes(): void
    {
        $http = new MockHttp();
        $admin = new FoxLoginAdmin(['apiKey' => 'sk_live_eu_x', 'httpClient' => $http->client, 'baseUrl' => 'https://api.test']);
        $labels = ['store' => 'kadikoy', 'roles' => ['owner', 'staff']];

        $http->queue(201, ['labels' => $labels] + Fixtures::user());
        $user = $admin->createUser('app_1', ['email' => 'a@b.com', 'country' => 'DE', 'labels' => $labels]);
        self::assertSame($labels, $user->labels);
        self::assertStringContainsString('"labels":{"store":"kadikoy","roles":["owner","staff"]}', (string) $http->lastRequest()?->getBody());

        $http->queue(201, self::invitation($labels));
        $invitation = $admin->createInvitation('app_1', ['email' => 'ayse@anka.com.tr', 'country' => 'TR', 'labels' => $labels]);
        self::assertSame($labels, $invitation->labels);
        self::assertStringContainsString('"labels":{"store":"kadikoy","roles":["owner","staff"]}', (string) $http->lastRequest()?->getBody());
    }
}
