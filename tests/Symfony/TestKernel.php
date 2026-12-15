<?php

declare(strict_types=1);

namespace FoxLogin\Tests\Symfony;

use FoxLogin\SessionClaims;
use FoxLogin\Symfony\FoxLoginAuthenticator;
use FoxLogin\Symfony\FoxLoginBundle;
use FoxLogin\Symfony\FoxLoginUser;
use FoxLogin\Symfony\JsonAccessDeniedHandler;
use FoxLogin\Tests\TestTokens;
use Symfony\Bundle\FrameworkBundle\FrameworkBundle;
use Symfony\Bundle\FrameworkBundle\Kernel\MicroKernelTrait;
use Symfony\Bundle\SecurityBundle\SecurityBundle;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Kernel;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;
use Symfony\Component\Security\Core\User\UserInterface;

/** A minimal app: FrameworkBundle, SecurityBundle and FoxLoginBundle with a stateless API firewall. */
final class TestKernel extends Kernel
{
    use MicroKernelTrait;

    /** @param array<string, mixed> $jwks */
    public function __construct(private readonly array $jwks)
    {
        parent::__construct('test', false);
    }

    public function registerBundles(): iterable
    {
        return [new FrameworkBundle(), new SecurityBundle(), new FoxLoginBundle()];
    }

    public function getCacheDir(): string
    {
        return sys_get_temp_dir() . '/foxlogin-php-symfony-test/' . md5(json_encode($this->jwks, JSON_THROW_ON_ERROR)) . '/cache';
    }

    public function getLogDir(): string
    {
        return sys_get_temp_dir() . '/foxlogin-php-symfony-test/log';
    }

    protected function configureContainer(ContainerConfigurator $c): void
    {
        $c->extension('framework', ['test' => true, 'secret' => 'test', 'http_method_override' => false, 'handle_all_throwables' => true, 'php_errors' => ['log' => true]]);
        $c->extension('foxlogin', ['application_id' => TestTokens::APP, 'verify_options' => ['keys' => $this->jwks]]);
        $c->extension('security', [
            'firewalls' => ['api' => [
                'pattern' => '^/api',
                'stateless' => true,
                'custom_authenticators' => [FoxLoginAuthenticator::class],
                'entry_point' => FoxLoginAuthenticator::class,
                'access_denied_handler' => JsonAccessDeniedHandler::class,
            ]],
            'access_control' => [
                ['path' => '^/api/public', 'roles' => 'PUBLIC_ACCESS'],
                ['path' => '^/api/admin', 'roles' => 'ROLE_ADMIN'],
                ['path' => '^/api', 'roles' => 'ROLE_USER'],
            ],
        ]);
    }

    protected function configureRoutes(RoutingConfigurator $routes): void
    {
        $routes->add('me', '/api/me')->controller([self::class, 'me']);
        $routes->add('admin', '/api/admin')->controller([self::class, 'me']);
        $routes->add('public', '/api/public')->controller([self::class, 'me']);
    }

    public static function me(Request $request, ?UserInterface $user = null): JsonResponse
    {
        $claims = $request->attributes->get(FoxLoginAuthenticator::ATTRIBUTE);
        return new JsonResponse([
            'id' => $claims instanceof SessionClaims ? $claims->sub : null,
            'roles' => $user instanceof FoxLoginUser ? $user->getRoles() : [],
        ]);
    }
}
