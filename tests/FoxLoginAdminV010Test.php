<?php

declare(strict_types=1);

namespace FoxLogin\Tests;

use FoxLogin\FoxLoginAdmin;
use FoxLogin\FoxLoginError;
use PHPUnit\Framework\TestCase;

/** SDK contract 0.10 management calls: users in batch, passkeys, invitations, providers. */
final class FoxLoginAdminV010Test extends TestCase
{
    private MockHttp $http;
    private FoxLoginAdmin $admin;

    protected function setUp(): void
    {
        $this->http = new MockHttp();
        $this->admin = new FoxLoginAdmin(['apiKey' => 'sk_live_eu_x', 'httpClient' => $this->http->client, 'baseUrl' => 'https://api.test']);
    }

    private function sent(): string
    {
        $request = $this->http->lastRequest();
        self::assertNotNull($request);
        return $request->getMethod() . ' ' . $request->getUri()->getPath() . ($request->getUri()->getQuery() !== '' ? '?' . $request->getUri()->getQuery() : '');
    }

    /**
     * @return array<string, mixed>
     */
    private static function invitation(array $extra = []): array
    {
        return $extra + [
            'id' => 'inv_tr_1',
            'region' => 'TR',
            'email' => 'ayse@anka.com.tr',
            'country' => 'TR',
            'name' => 'Ayşe',
            'labels' => ['role' => 'admin'],
            'profile' => ['team' => 'ops'],
            'redirect_url' => 'https://app.test/welcome',
            'inviter_name' => 'Mehmet',
            'invited_by' => 'key_1',
            'status' => 'pending',
            'created_at' => '2026-12-10T00:00:00Z',
            'expires_at' => '2026-12-17T00:00:00Z',
            'sent_at' => '2026-12-10T00:00:00Z',
            'send_count' => 1,
            'accepted_at' => null,
            'revoked_at' => null,
            'user_id' => null,
        ];
    }

    public function testBatchUsersAndTheApplicationsTokenAlgorithm(): void
    {
        $this->http->queue(200, [
            'data' => [Fixtures::user()],
            'not_found' => ['usr_eu_404'],
            'regions_unavailable' => ['TR'],
            'partial' => true,
        ]);
        $batch = $this->admin->batchUsers('app_1', ['usr_eu_1', 'usr_eu_404', 'usr_tr_1']);
        self::assertSame('POST /v1/applications/app_1/users/batch', $this->sent());
        self::assertSame(['ids' => ['usr_eu_1', 'usr_eu_404', 'usr_tr_1']], $this->http->lastRequestBody());
        self::assertSame('usr_eu_1', $batch['data'][0]->id);
        self::assertSame(['usr_eu_404'], $batch['notFound']);
        self::assertSame(['TR'], $batch['regionsUnavailable']);
        self::assertTrue($batch['partial']);

        $this->http->queue(200, ['id' => 'app_1', 'name' => 'Anka', 'region' => 'EU', 'publishable_key' => 'pk_live_eu_a', 'token_alg' => 'ML-DSA-44', 'created_at' => '2026-12-10T00:00:00Z']);
        self::assertSame('ML-DSA-44', $this->admin->getApplication('app_1')->tokenAlg);
        $this->http->queue(200, ['id' => 'app_2', 'name' => 'Old', 'region' => 'EU', 'publishable_key' => 'pk_live_eu_b', 'created_at' => '2026-12-10T00:00:00Z']);
        self::assertNull($this->admin->getApplication('app_2')->tokenAlg);
    }

    public function testUserPasskeys(): void
    {
        $this->http->queue(200, ['data' => [['id' => 'pk_1', 'name' => 'iPhone', 'backed_up' => true, 'created_at' => '2026-12-10T00:00:00Z', 'last_used_at' => '2026-12-10T01:00:00Z']]]);
        $passkeys = $this->admin->listUserPasskeys('app_1', 'usr_eu_1');
        self::assertSame('GET /v1/applications/app_1/users/usr_eu_1/passkeys', $this->sent());
        self::assertSame([['id' => 'pk_1', 'name' => 'iPhone', 'backedUp' => true, 'createdAt' => '2026-12-10T00:00:00Z', 'lastUsedAt' => '2026-12-10T01:00:00Z']], $passkeys);

        $this->http->queue(204);
        $this->admin->deleteUserPasskey('app_1', 'usr_eu_1', 'pk_1');
        self::assertSame('DELETE /v1/applications/app_1/users/usr_eu_1/passkeys/pk_1', $this->sent());
    }

    public function testInvitations(): void
    {
        $this->http->queue(201, self::invitation());
        $created = $this->admin->createInvitation('app_1', [
            'email' => 'ayse@anka.com.tr', 'country' => 'TR', 'name' => 'Ayşe', 'profile' => ['team' => 'ops'],
            'labels' => ['role' => 'admin'], 'redirectUrl' => 'https://app.test/welcome', 'expiresInDays' => 7, 'inviterName' => 'Mehmet',
        ]);
        self::assertSame('POST /v1/applications/app_1/invitations', $this->sent());
        self::assertSame([
            'email' => 'ayse@anka.com.tr', 'country' => 'TR', 'name' => 'Ayşe', 'profile' => ['team' => 'ops'],
            'labels' => ['role' => 'admin'], 'redirect_url' => 'https://app.test/welcome', 'expires_in_days' => 7, 'inviter_name' => 'Mehmet',
        ], $this->http->lastRequestBody());
        self::assertSame('inv_tr_1', $created->id);
        self::assertSame('TR', $created->region);
        self::assertSame('pending', $created->status);
        self::assertSame('Mehmet', $created->inviterName);
        self::assertSame(1, $created->sendCount);
        self::assertNull($created->userId);

        $this->http->queue(200, [
            'data' => [
                ['email' => 'ayse@anka.com.tr', 'status' => 'created', 'invitation' => self::invitation(), 'error' => null],
                ['email' => 'ali@anka.com.tr', 'status' => 'failed', 'invitation' => null, 'error' => ['code' => 'email_exists', 'message' => 'x', 'details' => ['user_id' => 'usr_tr_2']]],
            ],
            'created' => 1,
            'failed' => 1,
        ]);
        $bulk = $this->admin->bulkInvitations('app_1', ['emails' => ['ayse@anka.com.tr', 'ali@anka.com.tr'], 'country' => 'TR', 'expiresInDays' => 3]);
        self::assertSame('POST /v1/applications/app_1/invitations/bulk', $this->sent());
        self::assertSame(['emails' => ['ayse@anka.com.tr', 'ali@anka.com.tr'], 'country' => 'TR', 'expires_in_days' => 3], $this->http->lastRequestBody());
        self::assertSame(1, $bulk['created']);
        self::assertSame(1, $bulk['failed']);
        self::assertSame('inv_tr_1', $bulk['data'][0]['invitation']?->id);
        self::assertSame(['code' => 'email_exists', 'message' => 'x', 'details' => ['user_id' => 'usr_tr_2']], $bulk['data'][1]['error']);

        $this->http->queue(200, [
            'data' => [self::invitation()],
            'next_cursor' => 'cur_2',
            'partial' => false,
            'regions_unavailable' => [],
            'counts' => ['pending' => 1, 'accepted' => 4],
        ]);
        $list = $this->admin->listInvitations('app_1', ['status' => 'pending', 'email' => 'ayse@anka.com.tr', 'limit' => 50]);
        self::assertSame('GET /v1/applications/app_1/invitations?status=pending&email=ayse%40anka.com.tr&limit=50', $this->sent());
        self::assertSame('cur_2', $list['nextCursor']);
        self::assertSame(['pending' => 1, 'accepted' => 4], $list['counts']);
        self::assertCount(1, $list['data']);

        $this->http->queue(200, ['data' => []]);
        self::assertNull($this->admin->listInvitations('app_1')['nextCursor']);
        self::assertSame('GET /v1/applications/app_1/invitations', $this->sent());

        $this->http->queue(200, self::invitation());
        $this->admin->getInvitation('app_1', 'inv_tr_1');
        self::assertSame('GET /v1/applications/app_1/invitations/inv_tr_1', $this->sent());
        $this->http->queue(200, self::invitation(['status' => 'revoked', 'revoked_at' => '2026-12-11T00:00:00Z']));
        self::assertSame('revoked', $this->admin->revokeInvitation('app_1', 'inv_tr_1')->status);
        self::assertSame('POST /v1/applications/app_1/invitations/inv_tr_1/revoke', $this->sent());
        $this->http->queue(200, self::invitation(['send_count' => 2]));
        self::assertSame(2, $this->admin->resendInvitation('app_1', 'inv_tr_1')->sendCount);
        self::assertSame('POST /v1/applications/app_1/invitations/inv_tr_1/resend', $this->sent());

        $this->http->queue(409, ['error' => ['code' => 'invitation_exists', 'message' => 'x', 'details' => ['invitation_id' => 'inv_tr_1']]]);
        try {
            $this->admin->createInvitation('app_1', ['email' => 'ayse@anka.com.tr', 'country' => 'TR']);
            self::fail('Expected a FoxLoginError.');
        } catch (FoxLoginError $e) {
            self::assertSame('invitation_exists', $e->getErrorCode());
            self::assertSame(409, $e->getStatus());
        }
    }

    public function testProviders(): void
    {
        $github = [
            'provider' => 'github', 'enabled' => true, 'mode' => 'custom', 'client_id' => 'Iv1.abc', 'secret_set' => true,
            'status' => 'ready', 'redirect_url' => 'https://eu.auth.foxlogin.app/v1/oauth/github/callback', 'shown_name' => null,
        ];
        $google = ['provider' => 'google', 'enabled' => true, 'mode' => 'platform', 'client_id' => null, 'secret_set' => false, 'status' => 'ready', 'redirect_url' => null, 'shown_name' => 'Fox Login'];
        $this->http->queue(200, ['data' => [$google, $github]]);
        $list = $this->admin->listProviders('app_1');
        self::assertSame('GET /v1/applications/app_1/providers', $this->sent());
        self::assertSame('platform', $list[0]->mode);
        self::assertSame('Fox Login', $list[0]->shownName);
        self::assertTrue($list[1]->secretSet);

        $this->http->queue(200, $github);
        self::assertSame('Iv1.abc', $this->admin->getProvider('app_1', 'github')->clientId);
        self::assertSame('GET /v1/applications/app_1/providers/github', $this->sent());

        $this->http->queue(200, $github);
        $updated = $this->admin->updateProvider('app_1', 'github', [
            'enabled' => true,
            'mode' => 'custom',
            'credentials' => ['clientId' => 'Iv1.abc', 'clientSecret' => 'test-secret-not-real'],
        ]);
        self::assertSame('PUT /v1/applications/app_1/providers/github', $this->sent());
        self::assertSame(
            ['enabled' => true, 'mode' => 'custom', 'credentials' => ['client_id' => 'Iv1.abc', 'client_secret' => 'test-secret-not-real']],
            $this->http->lastRequestBody()
        );
        self::assertSame('ready', $updated->status);

        $apple = ['provider' => 'apple', 'enabled' => false, 'mode' => 'custom', 'client_id' => 'app.test.signin', 'secret_set' => true, 'team_id' => 'TEAM123', 'key_id' => 'KEY123'];
        $this->http->queue(200, $apple);
        $a = $this->admin->updateProvider('app_1', 'apple', ['credentials' => [
            'servicesId' => 'app.test.signin', 'teamId' => 'TEAM123', 'keyId' => 'KEY123', 'privateKey' => "-----BEGIN PRIVATE KEY-----\ntest\n-----END PRIVATE KEY-----",
        ]]);
        self::assertSame(['credentials' => [
            'services_id' => 'app.test.signin', 'team_id' => 'TEAM123', 'key_id' => 'KEY123', 'private_key' => "-----BEGIN PRIVATE KEY-----\ntest\n-----END PRIVATE KEY-----",
        ]], $this->http->lastRequestBody());
        self::assertSame('TEAM123', $a->teamId);
        self::assertSame('KEY123', $a->keyId);
    }
}
