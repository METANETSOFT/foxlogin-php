<?php

declare(strict_types=1);

namespace FoxLogin\Tests\Laravel;

use FoxLogin\Laravel\FoxLoginServiceProvider;
use FoxLogin\Tests\TestTokens;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;
use Orchestra\Testbench\TestCase;

final class LaravelIntegrationTest extends TestCase
{
    private static ?TestTokens $tokens = null;

    private static function tokens(): TestTokens
    {
        return self::$tokens ??= new TestTokens();
    }

    protected function getPackageProviders($app): array
    {
        return [FoxLoginServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('foxlogin.application_id', TestTokens::APP);
        $app['config']->set('foxlogin.verify_options', ['keys' => self::tokens()->jwks()]);
    }

    protected function defineRoutes($router): void
    {
        $me = fn (Request $request) => ['id' => $request->foxUser()?->sub];
        Route::middleware('foxlogin.auth')->get('/api/me', $me);
        Route::middleware('foxlogin.optional')->get('/api/maybe', $me);
        Route::middleware(['foxlogin.auth', 'foxlogin.label:role,admin,editor'])->get('/api/admin', $me);
        Route::middleware(['foxlogin.auth', 'foxlogin.fresh:300'])->get('/api/fresh', $me);
    }

    private function bearer(array $claims = []): array
    {
        return ['Authorization' => 'Bearer ' . self::tokens()->sign($claims)];
    }

    public function testConfigIsMergedAndPublishable(): void
    {
        self::assertSame('foxlogin_token', config('foxlogin.cookie'));
        self::assertArrayHasKey(
            realpath(__DIR__ . '/../../src/Laravel/config/foxlogin.php'),
            array_flip(array_map('realpath', array_keys(FoxLoginServiceProvider::pathsToPublish(FoxLoginServiceProvider::class, 'foxlogin-config'))))
        );
    }

    public function testRequireAuth(): void
    {
        $this->getJson('/api/me', $this->bearer())->assertOk()->assertExactJson(['id' => 'usr_eu_1']);

        $this->getJson('/api/me')->assertStatus(401)
            ->assertExactJson(['error' => ['code' => 'signed_out', 'message' => 'Sign in first.']]);
        $this->getJson('/api/me', ['Authorization' => 'Bearer bad.token.here'])->assertStatus(401)->assertJsonPath('error.code', 'invalid_token');
        $this->getJson('/api/me', $this->bearer(['app' => 'app_x', 'aud' => 'app_x']))->assertStatus(401)->assertJsonPath('error.code', 'wrong_application');
        $this->getJson('/api/me', $this->bearer(['req' => ['data_required']]))->assertStatus(403)->assertJsonPath('error.code', 'requirements_pending');
    }

    public function testTokenFromCookie(): void
    {
        $this->withUnencryptedCookie('foxlogin_token', self::tokens()->sign())
            ->withCredentials()->getJson('/api/me')->assertOk()->assertExactJson(['id' => 'usr_eu_1']);
    }

    public function testOptionalAuth(): void
    {
        $this->getJson('/api/maybe')->assertOk()->assertExactJson(['id' => null]);
        $this->getJson('/api/maybe', ['Authorization' => 'Bearer bad'])->assertOk()->assertExactJson(['id' => null]);
        $this->getJson('/api/maybe', $this->bearer())->assertOk()->assertExactJson(['id' => 'usr_eu_1']);
    }

    public function testRequireLabel(): void
    {
        $this->getJson('/api/admin', $this->bearer(['labels' => ['role' => ['staff', 'editor']]]))->assertOk();
        $this->getJson('/api/admin', $this->bearer(['labels' => ['role' => 'viewer']]))->assertStatus(403)
            ->assertExactJson(['error' => ['code' => 'forbidden', 'message' => 'You do not have access to this.']]);
        $this->getJson('/api/admin')->assertStatus(401)->assertJsonPath('error.code', 'signed_out');
    }

    public function testRequireFreshAuth(): void
    {
        $this->getJson('/api/fresh', $this->bearer(['auth_time' => time()]))->assertOk();
        $this->getJson('/api/fresh', $this->bearer(['auth_time' => time() - 3600]))->assertStatus(403)
            ->assertJsonPath('error.code', 'step_up_required')
            ->assertJsonPath('error.details.factor', 'password');
    }
}
