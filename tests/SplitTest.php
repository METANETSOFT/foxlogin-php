<?php

declare(strict_types=1);

namespace FoxLogin\Tests;

use FoxLogin\FoxLogin;
use FoxLogin\FoxLoginAdmin;
use FoxLogin\FoxLoginError;
use FoxLogin\Frontend\FoxLoginFrontend;
use FoxLogin\Frontend\Hosted;
use FoxLogin\Frontend\MagicLink;
use FoxLogin\Frontend\Mfa;
use FoxLogin\Frontend\Passkeys;
use FoxLogin\Frontend\Social;
use FoxLogin\Frontend\Sms;
use FoxLogin\Server\FoxLoginServer;
use FoxLogin\Server\TokenVerifier;
use PHPUnit\Framework\TestCase;

/** The frontend / server split: core client, feature units, all-in-one client, server. */
final class SplitTest extends TestCase
{
    private const FEATURE_METHODS = [
        'startPasskeyRegistration', 'listPasskeys', 'googleSignInUrl', 'oauthSignInUrl', 'handleRedirect',
        'sendMagicLink', 'signInWithMagicLink', 'signInWithMagicLinkCode', 'setupTotp', 'stepUp', 'sendSmsCode', 'signInWithSms',
        'hostedSignInUrl', 'handleHostedRedirect', 'lookupInvitation', 'acceptInvitation',
    ];

    public function testFrontendCoreHasNoFeatureMethods(): void
    {
        foreach (['signUp', 'startSignUp', 'signIn', 'sendSignInCode', 'startPasswordReset', 'verifyMfa', 'getToken', 'refresh', 'getProfile', 'signOut', 'locate', 'checkIp', 'request'] as $m) {
            self::assertTrue(method_exists(FoxLoginFrontend::class, $m), $m);
        }
        foreach (self::FEATURE_METHODS as $m) {
            self::assertFalse(method_exists(FoxLoginFrontend::class, $m), $m);
        }
    }

    public function testFoxLoginIsTheFrontendWithEveryFeature(): void
    {
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x']);
        self::assertInstanceOf(FoxLoginFrontend::class, $fox);
        foreach (self::FEATURE_METHODS as $m) {
            self::assertTrue(method_exists($fox, $m), $m);
        }
        self::assertSame(43, strlen(FoxLogin::createPkce()['verifier']));
        self::assertSame(43, strlen(Hosted::createPkce()['verifier']));
    }

    public function testFeatureUnitsTakeTheCoreClient(): void
    {
        $http = new MockHttp();
        $http->queue(202, ['status' => 'code_sent']);
        $fox = new FoxLoginFrontend(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $http->client]);

        self::assertSame(['status' => 'code_sent'], Sms::sendSmsCode($fox, ['phone' => '+90 532 123 45 67']));
        self::assertSame('eu.auth.foxlogin.app/v1/client/sign_in/sms', $http->hostPaths()[0]);
        self::assertSame(['phone' => '+905321234567'], $http->lastRequestBody());

        try {
            Passkeys::listPasskeys($fox);
            self::fail('listPasskeys must need a session');
        } catch (FoxLoginError $e) {
            self::assertSame('signed_out', $e->getErrorCode());
        }

        $url = Social::oauthSignInUrl($fox, ['provider' => 'github', 'redirectUri' => 'https://a.example/cb', 'state' => 's']);
        self::assertStringStartsWith('https://eu.auth.foxlogin.app/v1/oauth/github/start?publishable_key=pk_live_eu_x', $url);
    }

    public function testFeatureUnitsShareTheCoreSession(): void
    {
        $http = new MockHttp();
        $http->queue(200, Fixtures::session(1));
        $http->queue(200, ['auth_time' => 1_800_000_000, 'amr' => ['pwd'], 'mfa' => false, 'access_token' => 'at-fresh', 'expires_in' => 600]);
        $fox = new FoxLoginFrontend(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $http->client]);

        $fox->signIn(['email' => 'a@b.com', 'password' => 'pw']);
        self::assertSame(['authTime' => 1_800_000_000, 'amr' => ['pwd'], 'mfa' => false], Mfa::stepUp($fox, ['password' => 'pw']));
        self::assertSame('Bearer at1', $http->lastRequest()?->getHeaderLine('Authorization'));
        self::assertSame('at-fresh', $fox->getToken());
        self::assertNotNull(Hosted::hostedSignOutUrl($fox, ['redirectUri' => 'https://a.example/out']));
    }

    public function testSocialIgnoresMagicLinksMagicLinkHandlesThemFoxLoginDoesBoth(): void
    {
        $fox = new FoxLoginFrontend(['publishableKey' => 'pk_live_eu_x', 'httpClient' => (new MockHttp())->client]);
        self::assertNull(Social::handleRedirect($fox, ['fox_magic' => 'mlt_abc', 'fox_region' => 'EU']));
        self::assertNull(MagicLink::handleMagicLinkRedirect($fox, ['fox_code' => 'c', 'fox_region' => 'EU']));

        $http = new MockHttp();
        $http->queue(200, Fixtures::session(1));
        $all = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $http->client]);
        self::assertSame('signed_in', $all->handleRedirect(['fox_magic' => 'mlt_abc', 'fox_region' => 'EU'])['status'] ?? null);
        self::assertSame('eu.auth.foxlogin.app/v1/client/sign_in/magic_link/verify', $http->hostPaths()[0]);

        $http->queue(200, Fixtures::session(2));
        self::assertSame('signed_in', $all->handleRedirect(['fox_code' => 'c', 'fox_region' => 'EU', 'state' => 's'], 's')['status'] ?? null);
        self::assertSame('eu.auth.foxlogin.app/v1/client/oauth/token', $http->hostPaths()[1]);
    }

    public function testServerEntryPoint(): void
    {
        $admin = new FoxLoginAdmin(['secretKey' => 'sk_live_eu_x', 'baseUrl' => 'https://api.test']);
        self::assertInstanceOf(FoxLoginServer::class, $admin);
        self::assertInstanceOf(FoxLoginServer::class, new FoxLoginServer(['secretKey' => 'fk_live_x', 'baseUrl' => 'https://api.test']));
        try {
            new FoxLoginServer(['secretKey' => 'pk_live_eu_x']);
            self::fail('a publishable key is not a server key');
        } catch (FoxLoginError $e) {
            self::assertSame('invalid_api_key', $e->getErrorCode());
        }
        self::assertTrue(is_subclass_of(\FoxLogin\TokenVerifier::class, TokenVerifier::class));
        self::assertSame(TokenVerifier::ISSUER, \FoxLogin\TokenVerifier::ISSUER);
    }

    /** A program that uses only the frontend core never loads a feature unit or the server code. */
    public function testFrontendOnlyProgramLoadsNoFeatureOrServerCode(): void
    {
        $autoload = var_export(dirname(__DIR__) . '/vendor/autoload.php', true);
        $script = <<<PHP
            require {$autoload};
            \$fox = new FoxLogin\\Frontend\\FoxLoginFrontend(['publishableKey' => 'pk_live_eu_x']);
            \$fox->state();
            echo implode("\\n", get_included_files());
            PHP;
        $out = [];
        exec(escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg($script), $out, $code);
        self::assertSame(0, $code);
        $loaded = implode("\n", $out);
        self::assertStringContainsString('src/Frontend/FoxLoginFrontend.php', $loaded);
        foreach (['Social', 'MagicLink', 'Passkeys', 'Mfa', 'Sms', 'Hosted', 'Invitations'] as $unit) {
            self::assertStringNotContainsString("src/Frontend/{$unit}.php", $loaded, $unit);
        }
        self::assertStringNotContainsString('src/Server/', $loaded);
        self::assertStringNotContainsString('src/FoxLogin.php', $loaded);
    }
}
