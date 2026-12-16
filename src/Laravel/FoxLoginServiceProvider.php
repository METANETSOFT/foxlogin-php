<?php

declare(strict_types=1);

namespace FoxLogin\Laravel;

use FoxLogin\Laravel\Middleware\Authenticate;
use FoxLogin\Laravel\Middleware\OptionalAuthenticate;
use FoxLogin\Laravel\Middleware\RequireFreshAuth;
use FoxLogin\Laravel\Middleware\RequireLabel;
use FoxLogin\SessionClaims;
use Illuminate\Http\Request;
use Illuminate\Routing\Router;
use Illuminate\Support\ServiceProvider;

/**
 * The Laravel integration of Fox Login, found by package auto-discovery. It merges the
 * `foxlogin` config (publish it with `php artisan vendor:publish --tag=foxlogin-config`),
 * registers the route middleware `foxlogin.auth`, `foxlogin.optional`, `foxlogin.label` and
 * `foxlogin.fresh`, and adds `$request->foxUser()` (the verified `SessionClaims`, or null).
 *
 * Only this namespace uses Laravel; the rest of the SDK does not depend on it.
 */
class FoxLoginServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . '/config/foxlogin.php', 'foxlogin');
    }

    public function boot(Router $router): void
    {
        $this->publishes([
            __DIR__ . '/config/foxlogin.php' => $this->app->configPath('foxlogin.php'),
        ], 'foxlogin-config');

        $router->aliasMiddleware('foxlogin.auth', Authenticate::class);
        $router->aliasMiddleware('foxlogin.optional', OptionalAuthenticate::class);
        $router->aliasMiddleware('foxlogin.label', RequireLabel::class);
        $router->aliasMiddleware('foxlogin.fresh', RequireFreshAuth::class);

        if (!Request::hasMacro('foxUser')) {
            Request::macro('foxUser', function (): ?SessionClaims {
                /** @var Request $this */
                $claims = $this->attributes->get(Authenticate::ATTRIBUTE);
                return $claims instanceof SessionClaims ? $claims : null;
            });
        }
    }
}
