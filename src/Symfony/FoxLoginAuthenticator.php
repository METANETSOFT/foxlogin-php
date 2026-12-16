<?php

declare(strict_types=1);

namespace FoxLogin\Symfony;

use FoxLogin\FoxLoginError;
use FoxLogin\Server\RequestAuth;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Http\Authenticator\AbstractAuthenticator;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Passport;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;
use Symfony\Component\Security\Http\EntryPoint\AuthenticationEntryPointInterface;

/**
 * A Symfony Security authenticator for Fox Login access tokens, for a stateless firewall:
 *
 *   # config/packages/security.yaml
 *   security:
 *     firewalls:
 *       api:
 *         pattern: ^/api
 *         stateless: true
 *         custom_authenticators: [FoxLogin\Symfony\FoxLoginAuthenticator]
 *         entry_point: FoxLogin\Symfony\FoxLoginAuthenticator
 *         access_denied_handler: FoxLogin\Symfony\JsonAccessDeniedHandler
 *     access_control:
 *       - { path: ^/api/admin, roles: ROLE_ADMIN }
 *       - { path: ^/api, roles: ROLE_USER }
 *
 * The token is read from `Authorization: Bearer …`, else the `foxlogin_token` cookie. A valid
 * token signs in a `FoxLoginUser` (roles from the role label) and sets the request attribute
 * `foxUser` to the claims; a bad one is answered 401 (403 for a restricted token), and a
 * request without one reaches the entry point (401 `signed_out`) when access needs a user.
 */
class FoxLoginAuthenticator extends AbstractAuthenticator implements AuthenticationEntryPointInterface
{
    /** The request attribute the verified `SessionClaims` are stored under. */
    public const ATTRIBUTE = 'foxUser';

    /**
     * @param array<string, mixed> $options `TokenVerifier::verifyToken()` options
     *   (`applicationId` or `multiApp`, `algorithm`, …) and `cookieName` (string, or false).
     * @param string|null $roleLabel the label whose values become roles (`ROLE_<VALUE>`).
     */
    public function __construct(private readonly array $options = [], private readonly ?string $roleLabel = 'role')
    {
    }

    public function supports(Request $request): ?bool
    {
        return $this->token($request) !== null;
    }

    public function authenticate(Request $request): Passport
    {
        try {
            $claims = RequestAuth::authenticate($this->token($request), $this->options);
        } catch (FoxLoginError $e) {
            throw new FoxLoginAuthenticationException($e);
        }
        $request->attributes->set(self::ATTRIBUTE, $claims);
        $user = new FoxLoginUser($claims, FoxLoginUser::rolesOf($claims, $this->roleLabel));
        return new SelfValidatingPassport(new UserBadge($claims->sub, static fn () => $user));
    }

    public function onAuthenticationSuccess(Request $request, TokenInterface $token, string $firewallName): ?Response
    {
        return null;
    }

    public function onAuthenticationFailure(Request $request, AuthenticationException $exception): ?Response
    {
        $error = $exception instanceof FoxLoginAuthenticationException
            ? $exception->getFoxLoginError()
            : new FoxLoginError(401, 'invalid_token', 'Invalid token.');
        return self::errorResponse($error);
    }

    public function start(Request $request, ?AuthenticationException $authException = null): Response
    {
        return self::errorResponse(RequestAuth::signedOut());
    }

    /** @internal */
    public static function errorResponse(FoxLoginError $e): JsonResponse
    {
        return new JsonResponse(RequestAuth::errorBody($e), RequestAuth::status($e));
    }

    private function token(Request $request): ?string
    {
        $token = RequestAuth::token($request->headers->get('Authorization'), $request->headers->get('Cookie'), $this->options);
        $name = RequestAuth::cookieName($this->options);
        if ($token === null && $name !== null) {
            $value = $request->cookies->get($name);
            $token = is_string($value) && $value !== '' ? $value : null;
        }
        return $token;
    }
}
