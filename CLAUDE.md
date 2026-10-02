# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Stanje projekta

Korijen projekta je radna kopija privatnog repozitorija biblioteke `crveni-zmaj/sentinel-auth` (`origin` je `git@github.com:crveni-zmaj/sentinel-auth.git`, grana `main`, izdanja su tagovi `vX.Y.Z`). Ovdje se biblioteka razvija i nadograđuje; nema `index.php` ni aplikacijskog koda, nema konfiguracije lintera, a direktorij `tests/` još ne postoji iako ga `composer.json` navodi u `autoload-dev`.

- PHP: biblioteka zahtijeva `^8.4 || ^8.5` i `ext-pdo`; lokalno je instaliran PHP 8.5.
- Korijen projekta je ujedno i web root lokalnog Apachea (`http://localhost/crvenizmaj/`).
- Komentari u kodu, poruke izuzetaka, commit poruke i dokumentacija pišu se na srpskom/bosanskom jeziku (latinica). Commit poruke prate oblik `fix: ...` / `feat: ...`.
- `nbproject/`, `vendor/` i `composer.lock` su u `.gitignore` i ne commituju se.

`git-hab-token.txt` u korijenu projekta sadrži pristupni podatak. Ne čitaj ga, ne ispisuj i ne commituj (ignorisan je kroz `.gitignore`); pošto je korijen projekta ujedno i web root, datoteka je dostupna preko HTTP-a i treba je premjestiti izvan njega.

## Komande

```bash
composer install            # instalira dev zavisnosti (PHPUnit 11)
composer dump-autoload -o   # ponovo generiše autoloader
vendor/bin/phpunit tests    # pokreće testove (kada direktorij tests/ bude dodan)
```

Novo izdanje se objavljuje tagom (`git tag vX.Y.Z && git push origin main --tags`); projekti-potrošači ga povlače preko VCS repozitorija, a ne sa Packagista.

## Biblioteka sentinel-auth

Namespace je `CrveniZmaj\SentinelAuth\`, a izvorni kod je u `src/`. To je fork/refaktor biblioteke `cartalyst/sentinel`, nezavisan od frameworka, izgrađen na čistom PDO-u bez Illuminate zavisnosti.

### Povezivanje

`SentinelBootstrapper::create(array $config)` prima `\PDO` instancu i konfiguraciju, a vraća potpuno povezanu `Sentinel` fasadu; `createGuard()` sa istom konfiguracijom vraća `SessionGuard` (fasada + sesija/kolačić). Potpun primjer konfiguracije nalazi se u docblocku te klase. Stvari za čije razumijevanje treba pročitati više datoteka:

- **Dvije ciljne šeme.** Biblioteka je napravljena da služi dvije postojeće baze, a između njih se bira pomoću dvije konfiguracione opcije:
  - `auth_public` (novi Auth Service): `has_email_ci => true`, `throttle_strategy => 'log'`
  - `nnadmin` (postojeći produkcijski CMS): `has_email_ci => false`, `throttle_strategy => 'stateful'`
- **Throttle strategije.** `PdoThrottleRepositoryLog` je log neuspješnih pokušaja koji se vrednuje kroz klizni vremenski prozor, bez trajnog stanja bana: čekanje se računa od posljednjeg promašaja, uspješna prijava briše promašaje tog korisnika, a IP prag (broji sve promašaje sa adrese) namjerno je viši od korisničkog, da jedan korisnik ne blokira cijelu adresu. `PdoThrottleRepositoryStateful` čuva jedan red po paru `(type, identifier)` sa brojačima i radi nad postojećim kolonama tabele `nnadmin.throttle`, čija se šema ne smije mijenjati. Obje dijele obradu pragova kroz `ThresholdResolver` i provjeravaju tri nivoa: globalni, IP i korisnički.
- **Nazivi tabela** dolaze iz konfiguracije i ubacuju se u SQL interpolacijom, pa ih svaki repozitorij provjerava kroz `ValidatesIdentifier` (samo slova, brojevi i underscore).
- `dispatcher` i `hasher` su opcioni; podrazumijevane vrijednosti su `SimpleDispatcher` i `NativeHasher` (Argon2id).

### Tok autentifikacije (`Sentinel::authenticate`)

1. Prethodna provjera throttle-a bez korisnika (globalni i IP nivo); ako je pokušaj blokiran, baca se `ThrottlingException`.
2. Pronalazi se korisnik, zatim se throttle provjerava ponovo sa poznatim korisnikom (blokiran korisnik dobija `ThrottlingException` i sa pogrešnom lozinkom), pa se provjerava lozinka; nepostojeći korisnik i pogrešna lozinka upisuju neuspješan pokušaj i bacaju `AuthenticationException` sa istom opštom porukom.
3. Izvršavaju se konfigurisani checkpointi redom (`activation`, `throttle`); oni bacaju vlastite izuzetke (`NotActivatedException`, `ThrottlingException`). `throttle` checkpoint je od v1.1.0 suvišan, ali je zadržan.
4. Upisuje se uspješan pokušaj, bilježi prijava, okida događaj `sentinel.login` i vraća `['user' => UserInterface, 'persistence_code' => string]`. Persistence kod se izdaje pri svakoj prijavi; `$remember` na to ne utiče.

`Sentinel` ne čuva stanje HTTP sesije: vraća persistence kod, a pozivalac ga čuva i prosljeđuje metodama `check()` i `logout()`. To radi `SessionGuard`: kod drži u sesiji (`Sessions\NativeSession` ili `Sessions\MemcachedSession`), a u kolačiću samo kada je `$remember` true.

Ostale operacije fasade: `register` (vraća aktivacioni kod, osim kada je `$activate` true), `activate`, `requestPasswordReset`, `resetPassword` (pri uspjehu briše sve persistence kodove korisnika), `can`, `inRole`. Događaji koji se okidaju kroz dispatcher imaju nazive `sentinel.*` (`login`, `logout`, `activated`, `activation.created`, `reminder.created`, `password.reset`).

### Permisije (`PermissionsTrait`)

Permisije su `array<string,bool>`. Permisije rola spajaju se kao permisivna unija (bilo koje `true` pobjeđuje), a zatim ih korisničke permisije nadjačavaju u oba smjera, pa eksplicitno `false` kod korisnika opoziva ono što rola dodjeljuje. Redoslijed provjere je: tačan ključ, zatim wildcardi od najspecifičnijeg ka najopštijem (`a.b.*`, `a.*`), pa globalni `*`.

### Domenski objekti

`GenericUser` i `GenericRole` su obični DTO objekti iza interfejsa `UserInterface` / `RoleInterface`. Kolone specifične za šemu, koje jezgro ne poznaje, dostupne su kroz `getAttributes()`, a kod `GenericUser` i kroz `get()` / `$user->kolona` (lozinka je izuzeta).
