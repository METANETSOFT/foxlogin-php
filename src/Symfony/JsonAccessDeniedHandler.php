<?php

declare(strict_types=1);

namespace FoxLogin\Symfony;

use FoxLogin\Server\RequestAuth;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;
use Symfony\Component\Security\Http\Authorization\AccessDeniedHandlerInterface;

/** Answers a signed-in user who lacks a role (`access_control`, `#[IsGranted]`) with `403 forbidden` JSON. */
final class JsonAccessDeniedHandler implements AccessDeniedHandlerInterface
{
    public function handle(Request $request, AccessDeniedException $accessDeniedException): ?Response
    {
        return FoxLoginAuthenticator::errorResponse(RequestAuth::forbidden());
    }
}
