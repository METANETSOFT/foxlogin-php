<?php

declare(strict_types=1);

namespace FoxLogin\Symfony;

use FoxLogin\SessionClaims;
use Symfony\Component\Security\Core\User\UserInterface;

/**
 * The signed-in user of a request verified by `FoxLoginAuthenticator`: the token's claims and
 * roles derived from a label (`ROLE_USER`, plus `ROLE_<VALUE>` for each value of the role label).
 */
final class FoxLoginUser implements UserInterface
{
    /**
     * @param list<string> $roles
     */
    public function __construct(private readonly SessionClaims $claims, private readonly array $roles)
    {
    }

    public function getClaims(): SessionClaims
    {
        return $this->claims;
    }

    /** @return list<string> */
    public function getRoles(): array
    {
        return $this->roles;
    }

    public function getUserIdentifier(): string
    {
        return $this->claims->sub;
    }

    public function eraseCredentials(): void
    {
    }

    /**
     * The roles of claims: `ROLE_USER`, and `ROLE_<VALUE>` (upper case, other characters `_`)
     * for each value of label `$roleLabel` (null: none).
     *
     * @return list<string>
     */
    public static function rolesOf(SessionClaims $claims, ?string $roleLabel): array
    {
        $roles = ['ROLE_USER'];
        if ($roleLabel !== null && array_key_exists($roleLabel, $claims->labels)) {
            $values = $claims->labels[$roleLabel];
            foreach (is_array($values) ? $values : [$values] as $v) {
                $role = 'ROLE_' . strtoupper((string) preg_replace('/[^A-Za-z0-9]+/', '_', (string) $v));
                if ($role !== 'ROLE_' && !in_array($role, $roles, true)) {
                    $roles[] = $role;
                }
            }
        }
        return $roles;
    }
}
