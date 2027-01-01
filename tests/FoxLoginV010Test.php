<?php

declare(strict_types=1);

namespace FoxLogin\Tests;

use FoxLogin\FoxLogin;
use FoxLogin\FoxLoginError;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;

/**
 * SDK contract 0.10 client calls against a fake two-region server: EU at eu.auth.foxlogin.app,
 * TR at tr.auth.foxlogin.app. Every call is checked for its host, path, method and body.
 */
final class FoxLoginV010Test extends TestCase
{
    private const EU = 'https://eu.auth.foxlogin.app';
    private const TR = 'https://tr.auth.foxlogin.app';

    private MockHttp $http;
    /** @var array<string, \Closure(array<string, mixed>, RequestInterface): Response> "METHOD host/path" -> answer */
    private array $routes = [];
    /** @var array<string, mixed> */
    private array $appConfig = [];

    protected function setUp(): void
    {
        $this->http = new MockHttp();
        $this->appConfig = ['regions' => [
            'hosts' => ['EU' => self::EU, 'TR' => self::TR],
            'countries' => ['TR' => 'TR'],
            'default' => 'EU',
        ]];
        $this->http->router = function (RequestInterface $request): Response {
            $uri = $request->getUri();
            if ($uri->getPath() === '/v1/client/app') {
                return self::json(200, $this->appConfig);
            }
            $key = $request->getMethod() . ' ' . $uri->getHost() . $uri->getPath();
            $body = json_decode((string) $request->getBody(), true);
            if (isset($this->routes[$key])) {
                return ($this->routes[$key])(is_array($body) ? $body : [], $request);
            }
            return self::json(404, ['error' => ['code' => 'not_found', 'message' => "no route {$key}"]]);
        };
    }

    /**
     * @param array<string, mixed>|null $body
     */
    private static function json(int $status, ?array $body): Response
    {
        return new Response($status, [], $body !== null ? json_encode($body, JSON_THROW_ON_ERROR) : null);
    }

    /**
     * @param array<string, mixed>|null $answer
     */
    private function route(string $method, string $hostPath, int $status, ?array $answer): void
    {
        $this->routes["{$method} {$hostPath}"] = static fn (): Response => self::json($status, $answer);
    }

    private function fox(): FoxLogin
    {
        return new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $this->http->client]);
    }

    /**
     * @return array<string, mixed>
     */
    private static function trUser(): array
    {
        return array_merge(Fixtures::user(), ['id' => 'usr_tr_1', 'region' => 'TR', 'country' => 'TR']);
    }

    /**
     * @return array<string, mixed>
     */
    private static function trSession(int $n): array
    {
        return array_merge(['user' => self::trUser()], Fixtures::pair($n));
    }

    private static function bodyOf(RequestInterface $request): array
    {
        $decoded = json_decode((string) $request->getBody(), true);
        return is_array($decoded) ? $decoded : [];
    }

    private function requestTo(string $hostPath): RequestInterface
    {
        foreach (array_reverse($this->http->requests) as $entry) {
            $uri = $entry['request']->getUri();
            if ($uri->getHost() . $uri->getPath() === $hostPath) {
                return $entry['request'];
            }
        }
        self::fail("No request to {$hostPath}; sent: " . implode(', ', $this->http->hostPaths()));
    }

    private static function expectError(callable $fn, string $code): FoxLoginError
    {
        try {
            $fn();
        } catch (FoxLoginError $e) {
            self::assertSame($code, $e->getErrorCode(), $e->getMessage());
            return $e;
        }
        self::fail("Expected a FoxLoginError {$code}.");
    }

    private function signedInTr(): FoxLogin
    {
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/sign_in', 200, self::trSession(1));
        $this->route('POST', 'eu.auth.foxlogin.app/v1/client/locate', 200, ['region' => 'TR', 'host' => self::TR]);
        $fox = $this->fox();
        $fox->signIn(['email' => 'ayse@anka.com.tr', 'password' => 'pw']);
        return $fox;
    }

    public function testSignUpInStepsFollowsWrongRegionAndKeepsTheHost(): void
    {
        // The application's map does not know TR yet: the EU host answers wrong_region.
        $this->appConfig['regions']['countries'] = [];
        $this->route('POST', 'eu.auth.foxlogin.app/v1/client/sign_up/start', 409, ['error' => [
            'code' => 'wrong_region', 'message' => 'x', 'details' => ['region' => 'TR', 'host' => self::TR],
        ]]);
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/sign_up/start', 202, ['status' => 'verification_sent']);
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/sign_up/code', 200, ['status' => 'code_valid']);
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/sign_up/complete', 201, self::trSession(1));

        $fox = $this->fox();
        self::assertSame(['status' => 'verification_sent'], $fox->startSignUp(['email' => 'ayse@anka.com.tr', 'country' => 'TR']));
        self::assertSame(['email' => 'ayse@anka.com.tr', 'country' => 'TR'], self::bodyOf($this->requestTo('tr.auth.foxlogin.app/v1/client/sign_up/start')));
        self::assertSame(['status' => 'code_valid'], $fox->checkSignUpCode(['email' => 'ayse@anka.com.tr', 'code' => '123456']));

        $result = $fox->completeSignUp([
            'email' => 'ayse@anka.com.tr', 'code' => '123456', 'password' => 'correct horse battery',
            'name' => 'Ayşe', 'profile' => ['phone' => '+905321234567'],
        ]);
        self::assertSame('signed_in', $result['status']);
        self::assertSame('usr_tr_1', $fox->user()?->id);
        self::assertSame([
            'email' => 'ayse@anka.com.tr', 'code' => '123456', 'password' => 'correct horse battery',
            'name' => 'Ayşe', 'profile' => ['phone' => '+905321234567'],
        ], self::bodyOf($this->requestTo('tr.auth.foxlogin.app/v1/client/sign_up/complete')));
        self::assertNotContains('eu.auth.foxlogin.app/v1/client/locate', $this->http->hostPaths(), 'the sign-up host is remembered');

        $count = count($this->http->requests);
        $bad = self::expectError(fn () => $fox->startSignUp(['email' => 'ayse@anka', 'country' => 'TR']), 'invalid_email');
        self::assertSame(0, $bad->getStatus());
        self::expectError(fn () => $fox->completeSignUp(['email' => 'a@b.com', 'code' => '1', 'password' => 'p', 'profile' => ['phone' => '0532']]), 'invalid_field');
        self::assertCount($count, $this->http->requests, 'nothing sent for invalid input');
    }

    public function testPasswordResetByLink(): void
    {
        $this->route('POST', 'eu.auth.foxlogin.app/v1/client/locate', 200, ['region' => 'EU', 'host' => self::EU]);
        $this->route('POST', 'eu.auth.foxlogin.app/v1/client/password_reset', 202, ['status' => 'link_sent']);
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/password_reset/link/check', 200, ['status' => 'valid']);
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/password_reset/link/confirm', 200, self::trSession(2));

        $fox = $this->fox();
        self::assertSame(['status' => 'link_sent'], $fox->startPasswordReset(['email' => 'a@b.com', 'redirectUrl' => 'https://app.test/reset']));
        self::assertSame(['email' => 'a@b.com', 'redirect_url' => 'https://app.test/reset'], self::bodyOf($this->requestTo('eu.auth.foxlogin.app/v1/client/password_reset')));

        self::assertSame(['status' => 'valid'], $fox->checkPasswordResetLink(['token' => 'prt_tr_abc']));
        $result = $fox->confirmPasswordResetLink(['token' => 'prt_tr_abc', 'password' => 'new password 123']);
        self::assertSame('signed_in', $result['status']);
        self::assertSame(['token' => 'prt_tr_abc', 'password' => 'new password 123'], self::bodyOf($this->requestTo('tr.auth.foxlogin.app/v1/client/password_reset/link/confirm')));
        self::assertSame('at2', $fox->getToken());
    }

    public function testStepUpReplacesTheAccessTokenAndKeepsTheRefreshToken(): void
    {
        self::expectError(fn () => $this->fox()->stepUp(['password' => 'pw']), 'signed_out');

        $fox = $this->signedInTr();
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/step_up', 200, [
            'access_token' => 'at_fresh', 'token_type' => 'Bearer', 'expires_in' => 600,
            'auth_time' => 1797000000, 'amr' => ['pwd'], 'mfa' => false,
        ]);
        self::assertSame(['authTime' => 1797000000, 'amr' => ['pwd'], 'mfa' => false], $fox->stepUp(['password' => 'pw']));
        $request = $this->requestTo('tr.auth.foxlogin.app/v1/client/step_up');
        self::assertSame('Bearer at1', $request->getHeaderLine('Authorization'));
        self::assertSame(['password' => 'pw'], self::bodyOf($request));
        self::assertSame('at_fresh', $fox->getToken());

        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/token', 200, Fixtures::pair(5));
        $fox->refresh();
        self::assertSame(['refresh_token' => 'rt1'], self::bodyOf($this->requestTo('tr.auth.foxlogin.app/v1/client/token')), 'the refresh token stays');

        $count = count($this->http->requests);
        $both = self::expectError(fn () => $fox->stepUp(['password' => 'pw', 'code' => '123456']), 'invalid_field');
        self::assertSame(0, $both->getStatus());
        self::expectError(fn () => $fox->stepUp([]), 'invalid_field');
        self::assertCount($count, $this->http->requests);

        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/step_up', 200, [
            'access_token' => 'at_mfa', 'expires_in' => 600, 'auth_time' => 1797000100, 'amr' => ['otp'], 'mfa' => true,
        ]);
        self::assertTrue($fox->stepUp(['code' => '123456'])['mfa']);
        self::assertSame(['code' => '123456'], self::bodyOf($this->requestTo('tr.auth.foxlogin.app/v1/client/step_up')));
    }

    public function testInvitationsFollowTheTokensRegion(): void
    {
        $this->route('POST', 'eu.auth.foxlogin.app/v1/client/invitations/lookup', 409, ['error' => [
            'code' => 'wrong_region', 'message' => 'x', 'details' => ['region' => 'TR', 'host' => self::TR],
        ]]);
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/invitations/lookup', 200, [
            'status' => 'pending',
            'application' => ['id' => 'app_1', 'name' => 'Anka'],
            'email' => 'ayse@anka.com.tr',
            'country' => 'TR',
            'name' => 'Ayşe',
            'profile' => ['team' => 'ops'],
            'inviter_name' => 'Mehmet',
            'labels' => ['role' => 'admin'],
            'redirect_url' => 'https://app.test/welcome',
            'expires_at' => '2026-12-17T00:00:00Z',
            'password' => ['allowed' => true, 'required' => true],
            'user_fields' => ['team' => ['required' => true]],
        ]);
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/invitations/accept', 201, self::trSession(3));

        $fox = $this->fox();
        $info = $fox->lookupInvitation(['token' => 'fit_eu_abc']);
        self::assertSame(
            ['eu.auth.foxlogin.app/v1/client/invitations/lookup', 'tr.auth.foxlogin.app/v1/client/invitations/lookup'],
            array_values(array_filter($this->http->hostPaths(), static fn (string $p): bool => !str_ends_with($p, '/v1/client/app')))
        );
        self::assertSame('pending', $info['status']);
        self::assertSame(['id' => 'app_1', 'name' => 'Anka'], $info['application']);
        self::assertSame('Mehmet', $info['inviterName']);
        self::assertSame(['allowed' => true, 'required' => true], $info['password']);
        self::assertSame('https://app.test/welcome', $info['redirectUrl']);
        self::assertSame(['role' => 'admin'], $info['labels']);

        $result = $fox->acceptInvitation(['token' => 'fit_tr_abc', 'password' => 'correct horse battery', 'name' => 'Ayşe']);
        self::assertSame('signed_in', $result['status']);
        self::assertSame(
            ['token' => 'fit_tr_abc', 'password' => 'correct horse battery', 'name' => 'Ayşe'],
            self::bodyOf($this->requestTo('tr.auth.foxlogin.app/v1/client/invitations/accept'))
        );
    }

    public function testSocialProvidersAndRedirectErrors(): void
    {
        $fox = $this->fox();
        $url = $fox->oauthSignInUrl(['provider' => 'github', 'redirectUri' => 'https://app.test/cb', 'state' => 's1', 'codeChallenge' => 'c1']);
        self::assertSame(self::EU . '/v1/oauth/github/start?publishable_key=pk_live_eu_x&redirect_uri=https%3A%2F%2Fapp.test%2Fcb&state=s1&code_challenge=c1&code_challenge_method=S256', $url);
        foreach (['microsoft', 'apple'] as $provider) {
            self::assertStringContainsString("/v1/oauth/{$provider}/start?", $fox->oauthSignInUrl(['provider' => $provider, 'redirectUri' => 'https://app.test/cb']));
        }
        $bad = self::expectError(fn () => $fox->oauthSignInUrl(['provider' => 'facebook', 'redirectUri' => 'https://app.test/cb']), 'invalid_provider');
        self::assertSame(0, $bad->getStatus());
        self::assertSame('provider', $bad->getDetails()['field']);

        $denied = self::expectError(fn () => $fox->handleRedirect(['fox_error' => 'access_denied', 'state' => 's1'], 's1'), 'access_denied');
        self::assertSame('The sign-in did not finish (access_denied).', $denied->getMessage());
        self::assertFalse($denied->isRetryable());
        self::assertFalse(self::expectError(fn () => $fox->handleRedirect(['fox_error' => 'email_not_verified', 'state' => 's1'], 's1'), 'email_not_verified')->isRetryable());
        self::assertTrue(self::expectError(fn () => $fox->handleRedirect(['fox_error' => 'provider_error', 'state' => 's1'], 's1'), 'provider_error')->isRetryable());
        self::expectError(fn () => $fox->handleRedirect(['fox_code' => 'c', 'state' => 'other'], 's1'), 'invalid_state');
        self::assertNull($fox->handleRedirect(['page' => '2']));
        self::assertSame([], $this->http->requests);
    }

    public function testMagicLinksSignInAtTheLinksRegionWithTheKeptVerifierNotTheState(): void
    {
        $this->route('POST', 'eu.auth.foxlogin.app/v1/client/locate', 200, ['region' => 'TR', 'host' => self::TR]);
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/sign_in/magic_link', 202, ['status' => 'link_sent']);
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/sign_in/magic_link/verify', 200, self::trSession(4));

        $fox = $this->fox();
        self::assertSame(['status' => 'link_sent'], $fox->sendMagicLink(['email' => 'ayse@anka.com.tr', 'redirectUri' => 'https://app.test/magic']));
        $sent = self::bodyOf($this->requestTo('tr.auth.foxlogin.app/v1/client/sign_in/magic_link'));
        $challenge = $sent['code_challenge'] ?? '';
        self::assertSame(
            ['email' => 'ayse@anka.com.tr', 'redirect_uri' => 'https://app.test/magic', 'code_challenge' => $challenge],
            $sent
        );

        // The kept verifier ties the link to this client; a state kept for something else does not matter.
        $result = $fox->handleRedirect(['fox_magic' => 'mlt_abc', 'fox_region' => 'TR'], 'kept-elsewhere');
        self::assertSame('signed_in', $result['status'] ?? null);
        $verify = self::bodyOf($this->requestTo('tr.auth.foxlogin.app/v1/client/sign_in/magic_link/verify'));
        self::assertSame(['token', 'code_verifier'], array_keys($verify));
        self::assertSame('mlt_abc', $verify['token']);
        self::assertSame($challenge, rtrim(strtr(base64_encode(hash('sha256', $verify['code_verifier'], true)), '+/', '-_'), '='));
        self::assertSame('at4', $fox->getToken());
    }

    public function testSmsSecondFactor(): void
    {
        $this->route('POST', 'eu.auth.foxlogin.app/v1/client/locate', 200, ['region' => 'TR', 'host' => self::TR]);
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/sign_in', 200, ['status' => 'mfa_required', 'mfa_token' => 'mfa_1', 'factors' => ['totp', 'sms', 'passkey']]);
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/sign_in/mfa/sms', 202, ['status' => 'code_sent']);
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/sign_in/mfa', 200, self::trSession(1));

        $fox = $this->fox();
        $first = $fox->signIn(['email' => 'ayse@anka.com.tr', 'password' => 'pw']);
        self::assertSame(['status' => 'mfa_required', 'mfaToken' => 'mfa_1', 'factors' => ['totp', 'sms', 'passkey']], $first);
        self::assertSame(['status' => 'code_sent'], $fox->sendMfaSmsCode(['mfaToken' => 'mfa_1']));
        self::assertSame(['mfa_token' => 'mfa_1'], self::bodyOf($this->requestTo('tr.auth.foxlogin.app/v1/client/sign_in/mfa/sms')));
        self::assertSame('usr_tr_1', $fox->verifyMfa(['mfaToken' => 'mfa_1', 'code' => '123456', 'factor' => 'sms'])->id);
        self::assertSame(['mfa_token' => 'mfa_1', 'code' => '123456', 'factor' => 'sms'], self::bodyOf($this->requestTo('tr.auth.foxlogin.app/v1/client/sign_in/mfa')));

        // Setup for the signed-in user, at their region.
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/mfa/sms/setup', 202, ['status' => 'code_sent']);
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/mfa/sms/enable', 200, ['phone' => '+905321234567']);
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/mfa/sms/send', 202, ['status' => 'code_sent']);
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/mfa/sms/remove', 204, null);

        self::assertSame(['status' => 'code_sent'], $fox->setupSmsMfa(['phone' => '+90 532 123 45 67']));
        $setup = $this->requestTo('tr.auth.foxlogin.app/v1/client/mfa/sms/setup');
        self::assertSame(['phone' => '+905321234567'], self::bodyOf($setup));
        self::assertSame('Bearer at1', $setup->getHeaderLine('Authorization'));
        self::assertSame(['phone' => '+905321234567', 'user' => null], $fox->enableSmsMfa(['code' => '111111']));
        self::assertSame(['status' => 'code_sent'], $fox->sendSmsMfaCode());
        $fox->removeSmsMfa(['code' => '222222']);
        self::assertSame(['code' => '222222'], self::bodyOf($this->requestTo('tr.auth.foxlogin.app/v1/client/mfa/sms/remove')));

        $count = count($this->http->requests);
        self::expectError(fn () => $fox->setupSmsMfa(['phone' => '0532 123']), 'invalid_field');
        self::assertCount($count, $this->http->requests);
    }

    public function testSmsSetupDuringARequiredTwoFactorSignInStoresTheSession(): void
    {
        $this->route('POST', 'eu.auth.foxlogin.app/v1/client/locate', 200, ['region' => 'TR', 'host' => self::TR]);
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/sign_in', 200, ['status' => 'mfa_setup_required', 'mfa_token' => 'mfa_s', 'factors' => ['totp', 'sms']]);
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/mfa/sms/setup', 202, ['status' => 'code_sent']);
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/mfa/sms/enable', 200, array_merge(['phone' => '+905321234567'], self::trSession(6)));

        $fox = $this->fox();
        self::assertSame('mfa_setup_required', $fox->signIn(['email' => 'ayse@anka.com.tr', 'password' => 'pw'])['status']);
        $fox->setupSmsMfa(['phone' => '+905321234567', 'mfaToken' => 'mfa_s']);
        self::assertSame(['phone' => '+905321234567', 'mfa_token' => 'mfa_s'], self::bodyOf($this->requestTo('tr.auth.foxlogin.app/v1/client/mfa/sms/setup')));
        $enabled = $fox->enableSmsMfa(['code' => '123456', 'mfaToken' => 'mfa_s']);
        self::assertSame('usr_tr_1', $enabled['user']?->id);
        self::assertSame('at6', $fox->getToken());
    }

    public function testPasskeys(): void
    {
        $fox = $this->signedInTr();
        $options = ['challenge' => 'Y2g', 'rp' => ['id' => 'app.test', 'name' => 'Anka'], 'user' => ['id' => 'dQ', 'name' => 'ayse@anka.com.tr']];
        $passkey = ['id' => 'pk_1', 'name' => 'iPhone', 'backed_up' => true, 'created_at' => '2026-12-10T00:00:00Z', 'last_used_at' => null];
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/passkeys/register/start', 200, ['passkey_token' => 'pkt_1', 'options' => $options, 'expires_in' => 300]);
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/passkeys/register/finish', 201, $passkey);
        $this->route('GET', 'tr.auth.foxlogin.app/v1/client/passkeys', 200, ['data' => [$passkey]]);
        $this->route('PATCH', 'tr.auth.foxlogin.app/v1/client/passkeys/pk_1', 200, ['name' => 'Work phone'] + $passkey);
        $this->route('DELETE', 'tr.auth.foxlogin.app/v1/client/passkeys/pk_1', 204, null);

        self::assertSame(['passkeyToken' => 'pkt_1', 'options' => $options, 'expiresIn' => 300], $fox->startPasskeyRegistration());
        $credential = ['id' => 'cred', 'rawId' => 'cred', 'type' => 'public-key', 'response' => ['clientDataJSON' => 'e30', 'attestationObject' => 'o2']];
        $added = $fox->finishPasskeyRegistration(['passkeyToken' => 'pkt_1', 'credential' => json_encode($credential, JSON_THROW_ON_ERROR), 'name' => 'iPhone']);
        self::assertSame(['id' => 'pk_1', 'name' => 'iPhone', 'backedUp' => true, 'createdAt' => '2026-12-10T00:00:00Z', 'lastUsedAt' => null], $added);
        $finish = $this->requestTo('tr.auth.foxlogin.app/v1/client/passkeys/register/finish');
        self::assertSame(['passkey_token' => 'pkt_1', 'credential' => $credential, 'name' => 'iPhone'], self::bodyOf($finish));
        self::assertSame('Bearer at1', $finish->getHeaderLine('Authorization'));

        self::assertSame([$added], $fox->listPasskeys());
        self::assertSame('Work phone', $fox->renamePasskey(['id' => 'pk_1', 'name' => 'Work phone'])['name']);
        self::assertSame(['name' => 'Work phone'], self::bodyOf($this->requestTo('tr.auth.foxlogin.app/v1/client/passkeys/pk_1')));
        $fox->deletePasskey(['id' => 'pk_1']);
        self::assertSame('DELETE', $this->http->lastRequest()?->getMethod());

        $count = count($this->http->requests);
        self::expectError(fn () => $fox->finishPasskeyRegistration(['passkeyToken' => 'pkt_1', 'credential' => 'not json']), 'invalid_field');
        self::assertCount($count, $this->http->requests);
    }

    public function testPasskeySignInAndPasskeyAsSecondFactor(): void
    {
        $credential = ['id' => 'cred', 'type' => 'public-key', 'response' => ['signature' => 'c2ln']];
        $this->route('POST', 'eu.auth.foxlogin.app/v1/client/sign_in/passkey', 200, ['passkey_token' => 'pkt_s', 'options' => ['challenge' => 'Y2g'], 'expires_in' => 300]);
        $this->route('POST', 'eu.auth.foxlogin.app/v1/client/sign_in/passkey/verify', 200, self::trSession(7));

        $fox = $this->fox();
        self::assertSame('pkt_s', $fox->startPasskeySignIn()['passkeyToken']);
        $result = $fox->finishPasskeySignIn(['passkeyToken' => 'pkt_s', 'credential' => $credential]);
        self::assertSame('signed_in', $result['status']);
        self::assertSame('usr_tr_1', $fox->user()?->id);
        self::assertSame(['passkey_token' => 'pkt_s', 'credential' => $credential], self::bodyOf($this->requestTo('eu.auth.foxlogin.app/v1/client/sign_in/passkey/verify')));

        $this->route('POST', 'eu.auth.foxlogin.app/v1/client/locate', 200, ['region' => 'TR', 'host' => self::TR]);
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/sign_in', 200, ['status' => 'mfa_required', 'mfa_token' => 'mfa_p', 'factors' => ['passkey']]);
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/sign_in/mfa/passkey', 200, ['passkey_token' => 'pkt_m', 'options' => ['challenge' => 'bQ'], 'expires_in' => 300]);
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/sign_in/mfa/passkey/verify', 200, self::trSession(8));

        $other = $this->fox();
        $other->signIn(['email' => 'ayse@anka.com.tr', 'password' => 'pw']);
        self::assertSame('pkt_m', $other->startPasskeyMfa(['mfaToken' => 'mfa_p'])['passkeyToken']);
        self::assertSame(['mfa_token' => 'mfa_p'], self::bodyOf($this->requestTo('tr.auth.foxlogin.app/v1/client/sign_in/mfa/passkey')));
        self::assertSame('usr_tr_1', $other->finishPasskeyMfa(['mfaToken' => 'mfa_p', 'passkeyToken' => 'pkt_m', 'credential' => $credential])->id);
        self::assertSame(
            ['mfa_token' => 'mfa_p', 'passkey_token' => 'pkt_m', 'credential' => $credential],
            self::bodyOf($this->requestTo('tr.auth.foxlogin.app/v1/client/sign_in/mfa/passkey/verify'))
        );
        self::assertSame('at8', $other->getToken());
    }

    public function testHostedPagesWithPkceAndState(): void
    {
        $pkce = FoxLogin::createPkce();
        self::assertMatchesRegularExpression('/^[A-Za-z0-9_-]{43}$/', $pkce['verifier']);
        self::assertSame(rtrim(strtr(base64_encode(hash('sha256', $pkce['verifier'], true)), '+/', '-_'), '='), $pkce['challenge']);
        self::assertNotSame($pkce['verifier'], FoxLogin::createPkce()['verifier']);

        $fox = $this->fox();
        $url = $fox->hostedSignInUrl(['redirectUri' => 'https://app.test/cb', 'state' => 'st', 'codeChallenge' => $pkce['challenge'], 'page' => 'sign-up', 'locale' => 'tr']);
        $parts = parse_url($url);
        self::assertSame('eu.auth.foxlogin.app', $parts['host'] ?? null);
        self::assertSame('/hosted/sign-up', $parts['path'] ?? null);
        parse_str($parts['query'] ?? '', $query);
        self::assertSame([
            'publishable_key' => 'pk_live_eu_x',
            'redirect_uri' => 'https://app.test/cb',
            'state' => 'st',
            'code_challenge' => $pkce['challenge'],
            'code_challenge_method' => 'S256',
            'locale' => 'tr',
        ], $query);
        self::assertStringContainsString('/hosted/sign-in?', $fox->hostedSignInUrl(['redirectUri' => 'https://app.test/cb', 'state' => 'st', 'codeChallenge' => 'c']));
        self::expectError(fn () => $fox->hostedSignInUrl(['redirectUri' => 'https://app.test/cb', 'state' => 'st', 'codeChallenge' => 'c', 'page' => 'admin']), 'invalid_field');
        self::expectError(fn () => $fox->hostedSignInUrl(['redirectUri' => 'https://app.test/cb', 'state' => '', 'codeChallenge' => 'c']), 'invalid_state');

        $kept = ['state' => 'st', 'codeVerifier' => $pkce['verifier'], 'redirectUri' => 'https://app.test/cb'];
        self::assertNull($fox->handleHostedRedirect(['state' => 'st'], $kept));
        self::expectError(fn () => $fox->handleHostedRedirect(['code' => 'hc_1', 'state' => 'forged', 'fox_region' => 'TR'], $kept), 'invalid_state');
        self::expectError(fn () => $fox->handleHostedRedirect(['code' => 'hc_1', 'fox_region' => 'TR'], $kept), 'invalid_state');
        self::assertSame([], $this->http->requests, 'nothing sent before the state matches');

        self::assertNull($fox->hostedSignOutUrl(['redirectUri' => 'https://app.test/bye']));

        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/hosted/token', 200, self::trSession(9));
        $result = $fox->handleHostedRedirect(['code' => 'hc_1', 'state' => 'st', 'fox_region' => 'TR'], $kept);
        self::assertSame('signed_in', $result['status'] ?? null);
        self::assertSame(
            ['code' => 'hc_1', 'code_verifier' => $pkce['verifier'], 'redirect_uri' => 'https://app.test/cb'],
            self::bodyOf($this->requestTo('tr.auth.foxlogin.app/v1/client/hosted/token'))
        );
        self::assertSame('at9', $fox->getToken());

        $out = $fox->hostedSignOutUrl(['redirectUri' => 'https://app.test/bye', 'state' => 'o']);
        self::assertSame(self::TR . '/hosted/sign-out?publishable_key=pk_live_eu_x&redirect_uri=https%3A%2F%2Fapp.test%2Fbye&session_id=ses_1&state=o', $out);

        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/hosted/token', 400, ['error' => ['code' => 'invalid_grant', 'message' => 'x', 'details' => ['reason' => 'code_verifier_mismatch']]]);
        $refused = self::expectError(fn () => $fox->exchangeHostedCode(['code' => 'hc_2', 'codeVerifier' => 'v', 'redirectUri' => 'https://app.test/cb', 'region' => 'TR']), 'invalid_grant');
        self::assertSame('code_verifier_mismatch', $refused->getDetails()['reason']);
    }

    public function testTheSessionIdSurvivesStorage(): void
    {
        $storage = new \FoxLogin\MemoryStorage();
        $this->route('POST', 'eu.auth.foxlogin.app/v1/client/locate', 200, ['region' => 'TR', 'host' => self::TR]);
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/sign_in', 200, self::trSession(1));
        $first = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $this->http->client, 'storage' => $storage]);
        $first->signIn(['email' => 'ayse@anka.com.tr', 'password' => 'pw']);

        $second = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $this->http->client, 'storage' => $storage]);
        self::assertStringContainsString('session_id=ses_1', (string) $second->hostedSignOutUrl(['redirectUri' => 'https://app.test/bye']));
    }

    public function testAppConfigReadsTheNewSettings(): void
    {
        $this->appConfig += [
            'id' => 'app_1', 'name' => 'Anka',
            'sign_in' => ['methods' => ['password' => true, 'magic_link' => true], 'providers' => ['google' => true, 'github' => true]],
            'sign_up' => ['mode' => 'steps'],
            'password_reset' => ['method' => 'link'],
            'passkeys' => ['enabled' => true, 'rp_id' => 'app.test'],
        ];
        $config = $this->fox()->getAppConfig();
        self::assertSame(['mode' => 'steps'], $config->signUp);
        self::assertSame(['method' => 'link'], $config->passwordReset);
        self::assertSame(['enabled' => true, 'rp_id' => 'app.test'], $config->passkeys);
    }
}
