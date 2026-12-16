<?php

declare(strict_types=1);

namespace FoxLogin\Symfony;

use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpKernel\Bundle\AbstractBundle;

/**
 * The Symfony bundle of Fox Login: registers `FoxLoginAuthenticator` and
 * `JsonAccessDeniedHandler` as services, configured under `foxlogin`:
 *
 *   # config/packages/foxlogin.yaml
 *   foxlogin:
 *     application_id: '%env(FOXLOGIN_APPLICATION_ID)%'
 *     # multi_app: false, algorithm: ~ (EdDSA or ML-DSA-44), cookie: foxlogin_token (false: header only),
 *     # role_label: role (null: no roles from labels)
 *
 * Only this namespace uses Symfony; the rest of the SDK does not depend on it.
 */
final class FoxLoginBundle extends AbstractBundle
{
    protected string $extensionAlias = 'foxlogin';

    public function configure(DefinitionConfigurator $definition): void
    {
        $definition->rootNode()
            ->children()
                ->scalarNode('application_id')->defaultNull()->end()
                ->booleanNode('multi_app')->defaultFalse()->end()
                ->enumNode('algorithm')->values([null, 'EdDSA', 'ML-DSA-44'])->defaultNull()->end()
                ->variableNode('cookie')->defaultValue('foxlogin_token')->end()
                ->scalarNode('role_label')->defaultValue('role')->end()
                ->variableNode('verify_options')->defaultValue([])->info('More TokenVerifier::verifyToken() options (tests: keys).')->end()
            ->end();
    }

    /**
     * @param array<string, mixed> $config
     */
    public function loadExtension(array $config, ContainerConfigurator $container, ContainerBuilder $builder): void
    {
        $options = ['cookieName' => $config['cookie']];
        if ($config['application_id'] !== null && $config['application_id'] !== '') {
            $options['applicationId'] = $config['application_id'];
        }
        if ($config['multi_app']) {
            $options['multiApp'] = true;
        }
        if ($config['algorithm'] !== null) {
            $options['algorithm'] = $config['algorithm'];
        }
        $options = array_merge($options, (array) $config['verify_options']);

        $services = $container->services();
        $services->set(FoxLoginAuthenticator::class)->args([$options, $config['role_label']]);
        $services->set(JsonAccessDeniedHandler::class);
    }
}
