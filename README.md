# sentinel-auth

Autentifikacija i autorizacija nezavisna od frameworka: fork/refaktor biblioteke
`cartalyst/sentinel`, izgrađen na čistom PDO-u, bez Illuminate zavisnosti.

- prijava, odjava i "zapamti me" preko persistence kodova
- registracija sa aktivacijom, reset lozinke
- role i permisije (sa wildcardima)
- zaštita od pogađanja lozinke (throttling) po korisniku, IP adresi i globalno

Zahtjevi: PHP `^8.4 || ^8.5`, `ext-pdo`, MySQL/MariaDB.

## Instalacija

Paket nije na Packagistu, pa se repozitorij navodi u `composer.json` projekta:

```json
{
    "repositories": [
        { "type": "vcs", "url": "https://github.com/crveni-zmaj/sentinel-auth" }
    ],
    "require": {
        "crveni-zmaj/sentinel-auth": "^1.1"
    }
}
```

```bash
composer update crveni-zmaj/sentinel-auth
```

Repozitorij je privatan, pa Composeru treba pristup GitHubu (SSH ključ ili token).

## Upotreba

### Povezivanje

```php
use CrveniZmaj\SentinelAuth\SentinelBootstrapper;

$guard = SentinelBootstrapper::createGuard([
    'pdo' => $pdo, // \PDO instanca, preporučeno sa ERRMODE_EXCEPTION
    'tables' => [
        'users'        => 'users',
        'roles'        => 'roles',
        'role_users'   => 'role_users',
        'persistences' => 'persistences',
        'activations'  => 'activations',
        'reminders'    => 'reminders',
        'throttle'     => 'throttle',
    ],
    'has_email_ci'      => false,  // true ako tabela users ima kolonu email_ci
    'throttle_strategy' => 'log',  // 'log' | 'stateful'
    'throttle'          => [],     // pragovi, vidi "Pravila blokade"
    'activations'       => ['expires_minutes' => 1440],
    'reminders'         => ['expires_minutes' => 60],
    'checkpoints'       => ['activation'],
    'guard'             => [
        'remember_cookie' => 'sentinel_remember',
        'remember_days'   => 30,
        'secure_cookie'   => true, // false samo za lokalni razvoj bez HTTPS-a
    ],
]);

$sentinel = $guard->getSentinel();
```

`createGuard()` vraća `SessionGuard`, koji persistence kod čuva u sesiji i
kolačiću. Ako aplikacija sama upravlja sesijom, `SentinelBootstrapper::create()`
sa istom konfiguracijom vraća samo `Sentinel` fasadu.

Svi ključevi osim `pdo` su opcioni; gore su prikazane podrazumijevane
vrijednosti, osim za `checkpoints`, gdje je podrazumijevano
`['activation', 'throttle']`. Mogu se proslijediti i vlastiti `dispatcher`
(`DispatcherInterface`), `hasher` (`HasherInterface`) i `session`
(`SessionInterface`).

### Prijava i odjava

```php
use CrveniZmaj\SentinelAuth\Exceptions\AuthenticationException;
use CrveniZmaj\SentinelAuth\Exceptions\NotActivatedException;
use CrveniZmaj\SentinelAuth\Exceptions\ThrottlingException;

try {
    $user = $guard->authenticate(
        ['email' => $email, 'password' => $password],
        $_SERVER['REMOTE_ADDR'],
        $remember,
    );
} catch (ThrottlingException $e) {
    // previše pokušaja - poruka sadrži razlog
} catch (NotActivatedException $e) {
    // nalog nije aktiviran
} catch (AuthenticationException $e) {
    // pogrešni podaci
}

$user = $guard->check();   // trenutno prijavljeni korisnik ili null
$guard->logout();          // $guard->logout(true) odjavljuje sa svih uređaja
```

`ThrottlingException` i `NotActivatedException` hvataju se prije
`AuthenticationException`.

### Korisnici, role i permisije

```php
$result = $sentinel->register(['email' => $email, 'password' => $password]);
$sentinel->activate($result['user']->getUserId(), $result['activation_code']);

$sentinel->can($user, 'articles.edit');
$sentinel->inRole($user, 'admin');

$roles = $sentinel->getRoleRepository();
$roles->all();
$roles->syncRoles($user->getUserId(), [1, 3]);

$users = $sentinel->getUserRepository();
$users->update($user, ['first_name' => 'Pero']);

$user->first_name;        // kolone tabele users, osim lozinke
$user->get('last_name');
```

Permisije su `array<string,bool>`. Permisije rola se spajaju (bilo koje `true`
pobjeđuje), a zatim ih permisije korisnika nadjačavaju u oba smjera. Provjerava
se tačan ključ, pa wildcardi od najspecifičnijeg (`a.b.*`, `a.*`), pa `*`.

## Tabele

Nazivi tabela se zadaju kroz konfiguraciju; nazivi kolona su fiksni. Tabela
`users` može imati i dodatne kolone, koje su dostupne kroz `getAttributes()`.

| Tabela | Kolone koje paket koristi |
|---|---|
| `users` | `id`, `email`, `password`, `permissions` (JSON), `last_login`; opciono `email_ci` |
| `roles` | `id`, `slug`, `name`, `permissions` (JSON), `created_at`, `updated_at` |
| `role_users` | `user_id`, `role_id` (zajednički primarni ključ), `created_at`, `updated_at` |
| `persistences` | `user_id`, `code`, `created_at`, `updated_at` |
| `activations` | `user_id`, `code`, `completed`, `completed_at`, `created_at`, `updated_at` |
| `reminders` | `user_id`, `code`, `completed`, `completed_at`, `created_at`, `updated_at` |
| `throttle` (strategija `log`) | `type`, `user_id` (NULL), `ip`, `created_at` |

Strategija `stateful` radi nad postojećom tabelom `throttle` šeme `nnadmin`;
njene kolone su opisane u `PdoThrottleRepositoryStateful`.

## Pravila blokade

Opis važi za strategiju `log`. Svaki neuspješan pokušaj prijave upisuje jedan
red u tabelu `throttle`. Pokušaji se broje u prozoru od `window_minutes`
(podrazumijevano 60) na tri nivoa:

| Nivo | Šta se broji | Podrazumijevani pragovi |
|---|---|---|
| korisnik | pogrešne lozinke za tog korisnika | 5 → 60 s, 10 → 15 min |
| IP adresa | svi neuspješni pokušaji sa adrese | 20 → 5 min, 40 → 1 h, 100 → blokada 24 h |
| globalno | svi neuspješni pokušaji | 500 → 60 s, 1000 → 5 min |

- Kada korisnik dosegne svoj prag, čeka samo on; ostali sa iste adrese se
  prijavljuju normalno.
- Čekanje se računa od posljednjeg neuspješnog pokušaja.
- Blokiran korisnik dobija poruku o blokadi i kada unese pogrešnu lozinku, a
  pokušaji tokom blokade se ne upisuju.
- Uspješna prijava briše ranije neuspješne pokušaje tog korisnika.

Pragovi se mijenjaju kroz ključ `throttle`, u obliku
`[broj pokušaja => čekanje u sekundama]`:

```php
'throttle' => [
    'window_minutes'          => 60,
    'user_thresholds'         => [5 => 60, 10 => 900],
    'ip_thresholds'           => [20 => 300, 40 => 3600],
    'global_thresholds'       => [500 => 60, 1000 => 300],
    'ip_ban_threshold'        => 100,   // 0 isključuje
    'user_ban_threshold'      => 0,
    'global_ban_threshold'    => 0,
    'ban_retry_after_seconds' => 86400,
],
```

## Izmjene u verziji 1.1.0

- Throttling (`log`): viši IP pragovi, čekanje od posljednjeg pokušaja,
  uspješna prijava briše pokušaje korisnika.
- `Sentinel::authenticate()` provjerava blokadu korisnika prije lozinke i
  izdaje persistence kod pri svakoj prijavi (`persistence_code` više nije
  `null` kada je `$remember` false).
- Novo: `SessionGuard` i `SentinelBootstrapper::createGuard()`.
- Novo: `Sentinel::getUserRepository()`, `Sentinel::getRoleRepository()`,
  `RoleRepositoryInterface::all()` i `syncRoles()`. Vlastite implementacije
  tog interfejsa moraju dodati ove dvije metode.
- `GenericUser`: `get()` i pristup kolonama kao svojstvima.
- `NativeHasher`: bcrypt kao rezerva kada Argon2id nije dostupan.
