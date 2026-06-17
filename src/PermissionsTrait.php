<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth;

/**
 * Permission format: array<string,bool>, npr.:
 *   ['comments.moderate' => true, 'prodaja.*' => true, 'mali_oglasi.basic' => false]
 *
 * Pravila:
 * - Direktne permisije korisnika imaju prioritet nad rolama (override).
 * - 'false' eksplicitno OPOZIVA permisiju, čak i ako je rola dodjeljuje (npr.
 *   "ova specifična osoba sa rolom moderator NEMA pristup jednoj funkciji").
 * - Wildcard 'comments.*' => true daje sve 'comments.X' permisije, OSIM
 *   onih koje su eksplicitno 'false' negdje u finalnom merge-u.
 */
trait PermissionsTrait
{
    /**
     * @param array<string,bool> $userPermissions
     * @param list<array<string,bool>> $rolePermissionSets
     *
     * @return array<string,bool> Spojene permisije (user override > role)
     */
    protected function mergePermissions(array $userPermissions, array $rolePermissionSets): array
    {
        $merged = [];

        // Role permisije prvo (ako više rola daje istu permisiju različito,
        // 'true' pobjeđuje - "permissive union" za role-to-role).
        foreach ($rolePermissionSets as $rolePermissions) {
            foreach ($rolePermissions as $key => $value) {
                $merged[$key] = ($merged[$key] ?? false) || $value;
            }
        }

        // User-level permisije OVERRIDE-uju role permisije (i true i false).
        foreach ($userPermissions as $key => $value) {
            $merged[$key] = $value;
        }

        return $merged;
    }

    /**
     * @param array<string,bool> $permissions Već spojene (mergePermissions rezultat)
     */
    protected function permissionAllows(array $permissions, string $permission): bool
    {
        // 1. Eksplicitna tačna permisija ima najveći prioritet.
        if (array_key_exists($permission, $permissions)) {
            return $permissions[$permission];
        }

        // 2. Wildcard provjera: 'comments.moderate' -> traži 'comments.*'.
        $segments = explode('.', $permission);

        while (count($segments) > 1) {
            array_pop($segments);
            $wildcard = implode('.', $segments) . '.*';

            if (array_key_exists($wildcard, $permissions)) {
                return $permissions[$wildcard];
            }
        }

        // 3. Globalni superuser wildcard.
        if (array_key_exists('*', $permissions)) {
            return $permissions['*'];
        }

        return false;
    }
}
