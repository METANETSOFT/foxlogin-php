<?php

declare(strict_types=1);

namespace FoxLogin\Symfony;

use FoxLogin\FoxLoginError;
use Symfony\Component\Security\Core\Exception\AuthenticationException;

/** A refused Fox Login token; `getFoxLoginError()` has the code and status answered. */
final class FoxLoginAuthenticationException extends AuthenticationException
{
    private FoxLoginError $error;

    public function __construct(FoxLoginError $error)
    {
        parent::__construct($error->getMessage(), 0, $error);
        $this->error = $error;
    }

    public function getFoxLoginError(): FoxLoginError
    {
        return $this->error;
    }

    public function getMessageKey(): string
    {
        return $this->error->getMessage();
    }
}
