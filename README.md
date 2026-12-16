# sentinel-auth

Autentifikacija i autorizacija nezavisna od frameworka: fork/refaktor biblioteke
`cartalyst/sentinel`, izgrađen na čistom PDO-u, bez Illuminate zavisnosti.

- prijava, odjava i "zapamti me" preko persistence kodova
- registracija sa aktivacijom, reset lozinke
- role i permisije (sa wildcardima)
- zaštita od pogađanja lozinke (throttling) po korisniku, IP adresi i globalno

Zahtjevi: PHP `^8.4 || ^8.5`, `ext-pdo`, MySQL/MariaDB.

> **English:** framework-agnostic authentication and authorization for PHP 8.4+,
> a PDO-only fork of `cartalyst/sentinel` without Illuminate dependencies:
> login with persistence codes, activation, password reset, roles and
> wildcard permissions, and per-user/IP/global login throttling. The
> documentation and code comments are in Serbian/Bosnian.

## Instalacija

Paket nije na Packagistu, pa se repozitorij navodi u `composer.json` projekta:

```json
{
    "repositories": [
        { "type": "vcs", "url": "https://github.com/crvenizmaj/sentinel-auth" }
    ],
    "require": {
        "crvenizmaj/sentinel-auth": "^1.3"
    }
}
```

```bash
composer update crvenizmaj/sentinel-auth
```

Bez stavke `repositories` Composer ne nalazi paket, jer nije objavljen na Packagistu.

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
    'persistences'      => ['expires_minutes' => 43200], // ne kraće od remember_days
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
vrijednosti. Mogu se proslijediti i vlastiti `dispatcher`
(`DispatcherInterface`), `hasher` (`HasherInterface`) i `session`
(`SessionInterface`).

### Aplikacija koja sama upravlja sesijom

Bez `SessionGuard`-a aplikacija mora sama čuvati `persistence_code` iz
`authenticate()` (u sesiji, a za "zapamti me" i u kolačiću) i **pri svakom
zahtjevu** ga provjeriti:

```php
$user = $sentinel->check($persistenceCode);   // null: kod je opozvan ili istekao

$sentinel->logout($user, $persistenceCode);   // odjava briše kod
```

Ako aplikacija nakon prijave pamti samo ID korisnika u sesiji, opoziv prijave
nema učinka dok sesija ne istekne: odjava sa svih uređaja, reset lozinke,
rok važenja koda i brisanje korisnika ne prekidaju već otvorenu sesiju.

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

Zauzet email u `register()` i `update()` baca `UserExistsException`, a ostali
neispravni podaci `\InvalidArgumentException` (čija je `UserExistsException`
podklasa).

### Reset lozinke

```php
$code = $sentinel->requestPasswordReset($user);   // šalje se korisniku, važi 1 h

$sentinel->resetPassword($userId, $code, $novaLozinka);   // false: kod ne važi
```

Novi kod poništava ranije neiskorištene. Uspješan reset odjavljuje korisnika
sa svih uređaja. Neispravna nova lozinka baca `\InvalidArgumentException`, a
kod ostaje važeći. Promjena lozinke kroz `update()` **ne** odjavljuje ostale
uređaje; za to pozvati `$sentinel->logout($user, null, true)`.

### Čišćenje isteklih redova

Istekli kodovi i stari promašaji više ne važe, ali ostaju u bazi dok se ne
obrišu. Brisanje se pokreće povremeno (npr. dnevni cron), sa istim nazivima
tabela i rokovima kao u konfiguraciji aplikacije:

```php
use CrveniZmaj\SentinelAuth\Activations\PdoActivationRepository;
use CrveniZmaj\SentinelAuth\Persistences\PdoPersistenceRepository;
use CrveniZmaj\SentinelAuth\Reminders\PdoReminderRepository;
use CrveniZmaj\SentinelAuth\Throttling\PdoThrottleRepositoryLog;

(new PdoPersistenceRepository($pdo, ['table' => 'persistences']))->removeExpired();
(new PdoActivationRepository($pdo, ['table' => 'activations']))->removeExpired();
(new PdoReminderRepository($pdo, ['table' => 'reminders']))->removeExpired();
(new PdoThrottleRepositoryLog($pdo, ['table' => 'throttle']))->removeExpired();   // samo strategija 'log'
```

### Događaji i proširenja

Kroz `dispatcher` se okidaju događaji; slušalac prima niz (payload):

| Događaj | Payload |
|---|---|
| `sentinel.login`, `sentinel.logout` | `[UserInterface]` |
| `sentinel.registered`, `sentinel.user.updated` | `[UserInterface]` |
| `sentinel.activated`, `sentinel.password.reset` | `[UserInterface]` |
| `sentinel.activation.created`, `sentinel.reminder.created` | `[UserInterface, string $code]` |
| `sentinel.role.assigned`, `sentinel.role.removed` | `[int $userId, int $roleId]` |

```php
$dispatcher = new CrveniZmaj\SentinelAuth\Events\SimpleDispatcher();
$dispatcher->listen('sentinel.login', function (array $payload): void {
    [$user] = $payload;
});
// ... 'dispatcher' => $dispatcher u konfiguraciji
```

Zamjenjivi dijelovi, kroz konfiguraciju: `hasher` (`HasherInterface`),
`dispatcher` (`DispatcherInterface`) i `session` (`SessionInterface`).
Repozitoriji imaju interfejse (`UserRepositoryInterface`,
`RoleRepositoryInterface`, `PersistenceRepositoryInterface`,
`ActivationRepositoryInterface`, `ReminderRepositoryInterface`,
`ThrottleRepositoryInterface`), ali ih `SentinelBootstrapper` ne prima kroz
konfiguraciju; vlastita implementacija se prosljeđuje konstruktoru klase
`Sentinel`. Isto važi za vlastite checkpointe (`CheckpointInterface`).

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
| `throttle` (strategija `stateful`) | `id`, `type`, `user_id`, `ip`, `attempts`, `suspended`, `banned`, `last_attempt_at`, `suspended_at`, `created_at`, `updated_at` |

### Nova baza

[`database/schema.sql`](database/schema.sql) pravi sve tabele za novu
instalaciju (MySQL 8.0+ ili MariaDB 10.5+). Tabela `throttle` ima kolone za
obje strategije, pa se strategija bira samo u konfiguraciji. Za
`'has_email_ci' => true` u datoteci je opisana dodatna kolona `email_ci`.

```bash
mysql -u korisnik -p baza < vendor/crvenizmaj/sentinel-auth/database/schema.sql
```

### Nadogradnja baze sa Cartalyst Sentinela 2

[`database/upgrade-from-cartalyst.sql`](database/upgrade-from-cartalyst.sql)
dovodi postojeće Cartalyst Sentinel 2 tabele na šemu koju paket koristi.
Skripta samo dodaje kolone (sa podrazumijevanim vrijednostima) i indekse, pa
aplikacije koje i dalje koriste Cartalyst Sentinel nad istom bazom rade bez
izmjena. Pokreće se jednom, nakon backupa:

```bash
mysql -u korisnik -p baza < vendor/crvenizmaj/sentinel-auth/database/upgrade-from-cartalyst.sql
```

Nakon nadogradnje rade obje throttle strategije; konfiguracija je
`'has_email_ci' => false` i `'throttle_strategy' => 'stateful'` (ili `'log'`).
Dok Cartalyst aplikacije rade nad istom bazom, važi sljedeće:

- Lozinke su zajedničke. Paket pri prijavi prepisuje bcrypt hash u Argon2id,
  a Cartalyst ga i dalje provjerava.
- Prijave, reset i aktivacioni linkovi nisu zajednički (različit format
  kodova), pa se korisnik u aplikaciju na paketu prijavljuje ponovo. Završene
  aktivacije važe i za paket.
- Throttle se ne broji zajedno: Cartalyst upisuje red po pokušaju, a paket
  vodi vlastite redove.

Na kraju skripte su, kao komentari, opcioni koraci za vrijeme kada nijedna
aplikacija više ne koristi Cartalyst Sentinel: strani ključevi i brisanje
starih redova.

## Pravila blokade

Opis važi za strategiju `log`. Svaki neuspješan pokušaj prijave upisuje jedan
red u tabelu `throttle`. Pokušaji se broje u prozoru od `window_minutes`
(podrazumijevano 60) na tri nivoa:

| Nivo | Šta se broji | Podrazumijevani pragovi |
|---|---|---|
| korisnik | pogrešne lozinke za tog korisnika | 5 → 60 s, 10 → 15 min |
| IP adresa | svi neuspješni pokušaji sa adrese | 20 → 5 min, 30 → blokada 24 h |
| globalno | svi neuspješni pokušaji | 500 → 60 s, 1000 → 5 min |

- Kada korisnik dosegne svoj prag, čeka samo on; ostali sa iste adrese se
  prijavljuju normalno.
- Čekanje se računa od posljednjeg neuspješnog pokušaja.
- Blokiran korisnik dobija poruku o blokadi i kada unese pogrešnu lozinku, a
  pokušaji tokom blokade se ne upisuju.
- Uspješna prijava briše ranije neuspješne pokušaje tog korisnika.
- Kada broj pokušaja u prozoru dosegne ban prag, upisuje se red tipa `ban` i
  nivo je blokiran `ban_retry_after_seconds` od tog trenutka, i kada je to
  duže od prozora.

Strategija `stateful` vodi jedan red sa brojačem po nivou, sa istim
podrazumijevanim pragovima osim IP nivoa (5 → 60 s, 10 → 5 min,
20 → 1 h, 50 → trajni ban). Razlike u odnosu na `log`:

- Uspješna prijava resetuje samo brojač tog korisnika.
- IP i globalni brojač kreću od nule kada od kraja čekanja prođe
  `window_minutes` bez novog promašaja.
- Ban ne ističe: korisnik dobija poruku da se obrati administratoru, koji
  skida ban u tabeli (`banned = 0, attempts = 0`; bez resetovanja brojača
  već sljedeći promašaj ponovo dovodi do bana).

Pragovi se mijenjaju kroz ključ `throttle`, u obliku
`[broj pokušaja => čekanje u sekundama]`:

```php
'throttle' => [
    'window_minutes'          => 60,
    'user_thresholds'         => [5 => 60, 10 => 900],
    'ip_thresholds'           => [20 => 300],
    'global_thresholds'       => [500 => 60, 1000 => 300],
    'ip_ban_threshold'        => 30,    // 0 isključuje
    'user_ban_threshold'      => 0,
    'global_ban_threshold'    => 0,
    'ban_retry_after_seconds' => 86400,
    'ipv6_prefix'             => 64,    // IPv6 se broji po mreži; 128 = po adresi
],
```

IP nivo broji IPv6 adrese po mreži dužine `ipv6_prefix` (podrazumijevano
`/64`, koju korisnik obično dobija cijelu), pa napadač mijenjanjem adrese
unutar svoje mreže ne zaobilazi IP nivo. U koloni `ip` se tada upisuje mreža
(`2001:db8:1:2::/64`). IPv4-mapped adresa (`::ffff:203.0.113.10`) broji se
kao IPv4. Opcija važi za obje strategije.

## Poznata ograničenja

- Prijava sa nepostojećim emailom hashira unesenu lozinku, da vrijeme
  odgovora ne otkrije da li nalog postoji. Lažni rad koristi podrazumijevani
  algoritam (Argon2id); kada su lozinke u bazi još bcrypt hashovi (baza
  preuzeta iz Cartalyst Sentinela), vremena se razlikuju dok se hashovi ne
  obnove pri prijavi.
- Throttle pokriva samo prijavu. Zahtjeve za registraciju i reset lozinke
  aplikacija treba ograničiti sama.
- Ban kod strategije `stateful` ne ističe; skida se direktno u bazi
  (`banned = 0, attempts = 0`).
- Korisnički nivo throttle-a postoji samo za postojeće naloge: nakon pet
  promašaja postojeći email dobija poruku o blokadi, a nepostojeći ne (do IP
  praga), pa se iz toga može zaključiti da nalog postoji. Aplikacija kojoj to
  smeta ograničava broj prijava po unesenom emailu sama (npr. u Memcachedu),
  nezavisno od toga da li nalog postoji.
- Throttle se provjerava prije provjere lozinke, pa istovremeni zahtjevi koji
  stignu prije prve blokade prolaze svi (blokada nakon njih traje kako treba).
  Broj istovremenih zahtjeva na stranicu za prijavu ograničava web server ili
  reverse proxy.
- Vlastiti `HasherInterface` treba parametar sa lozinkom označiti sa
  `#[\SensitiveParameter]`, da lozinka ne uđe u stack trace.

## Sigurnost

Ranjivosti se prijavljuju privatno, kako je opisano u [SECURITY.md](SECURITY.md),
a ne kroz javni issue.

## Licenca

BSD-3-Clause (fajl `LICENSE`). Paket je izveden iz `cartalyst/sentinel`
(Copyright (c) 2011-2022, Cartalyst LLC, isto BSD-3-Clause), pa obje napomene
o autorskim pravima moraju ostati uz svaku kopiju paketa.

## Izmjene u verziji 1.3.0

Ispravke sigurnosti. Šema baze i interfejsi se ne mijenjaju.

### Nadogradnja projekta sa 1.2 na 1.3

1. U `composer.json` staviti `"crvenizmaj/sentinel-auth": "^1.3"` i pokrenuti
   `composer update crvenizmaj/sentinel-auth`.
2. Ništa drugo nije potrebno: prijavljeni korisnici ostaju prijavljeni.
3. Povratak na 1.2.x odjavljuje korisnike koji su se prijavili pod 1.3
   (1.2.x ne prepoznaje hashirane kodove).

Ko želi da kodovi u čistom obliku iz ranijih verzija odmah prestanu da važe
(npr. nakon sumnje da je baza procurila), briše ih; ti korisnici se
prijavljuju ponovo. Cartalyst kodovi (32 znaka) ovim nisu obuhvaćeni:

```sql
DELETE FROM persistences WHERE code NOT LIKE 'sha256:%' AND CHAR_LENGTH(code) = 64;
```

### Promjene ponašanja

- Persistence kodovi se u bazi čuvaju kao `sha256:` + SHA-256 koda, kao što
  se reset i aktivacioni kodovi već čuvaju hashirani, pa ni curenje baze
  ne daje upotrebljive prijave. Kodovi u čistom obliku iz ranijih verzija
  važe do isteka roka (`persistences.expires_minutes`, podrazumijevano
  30 dana). Podrška za njih ostaje do sljedeće major verzije.
- Throttling: IP nivo broji IPv6 adrese po `/64` mreži (nova opcija
  `throttle.ipv6_prefix`), a IPv4-mapped adrese kao IPv4. Brojanje za IPv6
  adrese nakon nadogradnje kreće od nule.

### Ispravke

- Throttling (`stateful`): istovremeni promašaji se sada svi broje. Ranije
  su paralelni zahtjevi čitali isti brojač i upisivali istu vrijednost, pa
  je napadač sa 20 istovremenih pokušaja trošio samo jedan i nikad nije
  dolazio do bana. Upis promašaja sada zaključava redove
  (`SELECT ... FOR UPDATE` u transakciji, ili u transakciji pozivaoca ako
  je već otvorena).
- Lozinke, persistence, aktivacioni i reset kodovi su označeni sa
  `#[\SensitiveParameter]`, pa ne ulaze u stack trace (logovi grešaka,
  stranice sa greškom kada je `zend.exception_ignore_args` isključen).
- `var_dump()` / `print_r()` objekta `GenericUser` ne prikazuju hash lozinke.
- `SessionGuard`: prijava bez "zapamti me" briše postojeći remember kolačić.
  Ranije je stari kolačić (i drugog korisnika istog pregledača) nakon isteka
  sesije ponovo prijavljivao svog vlasnika.
- `MemcachedSession`: ID sesije iz kolačića za koji na serveru nema podataka
  se ne koristi, nego se pri prvom upisu izdaje novi (strict mode).
- Provjera formata kodova i naziva tabela više ne propušta završni prelom
  linije (`\z` umjesto `$` u regularnim izrazima).

## Izmjene u verziji 1.2.2

### Novo ime paketa

Paket se od ove verzije zove `crvenizmaj/sentinel-auth` (ranije
`crveni-zmaj/sentinel-auth`), a repozitorij je
`https://github.com/crvenizmaj/sentinel-auth`. Namespace `CrveniZmaj\SentinelAuth`
i kod se ne mijenjaju. Verzije do 1.2.1 ostaju dostupne pod starim imenom.

Prelazak u projektu:

1. U `composer.json` zamijeniti `"crveni-zmaj/sentinel-auth"` sa
   `"crvenizmaj/sentinel-auth": "^1.2.2"`, a URL u `repositories` sa
   `https://github.com/crvenizmaj/sentinel-auth`.
2. Pokrenuti `composer update crvenizmaj/sentinel-auth`. Composer uklanja stari
   paket i instalira novi; putanja u `vendor/` postaje `vendor/crvenizmaj/`.

### Ostalo

- Dokumentacija i metapodaci paketa za javni repozitorij: `SECURITY.md`,
  odjeljci "Poznata ograničenja" i "Sigurnost", kratak opis na engleskom,
  polja `authors`, `homepage`, `keywords` i `support` u `composer.json`.
- Komentari u kodu više ne navode nazive konkretnih baza. Kod se nije mijenjao.

## Izmjene u verziji 1.2.1

- `LICENSE`: dodata napomena o autorskim pravima Cartalyst LLC, koju traži
  licenca originalnog paketa. Kod se nije mijenjao.

## Izmjene u verziji 1.2.0

### Nadogradnja projekta sa 1.1 na 1.2

1. U `composer.json` staviti `"crvenizmaj/sentinel-auth": "^1.2.2"` i pokrenuti
   `composer update crvenizmaj/sentinel-auth`.
2. Šema baze se ne mijenja. Strategija `log` upisuje i redove tipa `ban` u
   postojeću tabelu `throttle`.
3. Vlastite implementacije interfejsa moraju dodati nove metode:
   `SessionInterface::regenerate()` i
   `PersistenceRepositoryInterface::removeExpired()`.
4. Slušaoci događaja `sentinel.activated` i `sentinel.password.reset` sada
   dobijaju `[UserInterface]` umjesto `[userId]`.
5. Iz konfiguracije se može izbaciti `'throttle'` u `checkpoints`: ta provjera
   se radi u `authenticate()`. Ko želi provjeru aktivacije, navodi
   `'checkpoints' => ['activation']` (to je i podrazumijevano).
6. Za poruku o blokadi koristiti `$e->getMessage()` iz `ThrottlingException`
   ("... za 5 min", "... za 24 h"); `retryAfterSeconds` može biti i 86400.
7. Dodati povremeno čišćenje, vidi "Čišćenje isteklih redova".

Šta korisnici primijete odmah nakon nadogradnje:

- Prijave starije od 30 dana prestaju da važe (persistence kodovi sada ističu).
- Reset i aktivacioni linkovi poslani prije nadogradnje ne rade; treba
  zatražiti novi.
- Adresa sa koje stigne 30 neuspješnih prijava u sat vremena blokirana je 24 h.

### Ispravke

- Throttling (`stateful`): blokada je ranije izostajala, jer se `suspended_at`
  nije upisivao. Čekanje se sada računa od posljednjeg pokušaja, a vremena
  računa baza.
- Throttling (`stateful`): uspješna prijava resetuje samo brojač tog
  korisnika; ranije je resetovala i IP i globalni brojač. Oni kreću od nule
  nakon `window_minutes` mirovanja (nova opcija, podrazumijevano 60).
- Throttling (`log`): ban traje `ban_retry_after_seconds` i kada je to duže
  od prozora (novi tip reda `ban` u tabeli `throttle`).
- Throttling (`log`): podrazumijevani IP pragovi su 20 → 5 min i ban na 30
  (ranije 40 → 1 h i ban na 100, koji u prozoru od 60 min nisu bili dostižni).
- Persistence kodovi važe `persistences.expires_minutes` od izdavanja
  (podrazumijevano 30 dana); ranije nisu isticali.
- Rokovi aktivacionih, reset i persistence kodova i `last_login` računaju se
  satom baze. Ranije se koristio PHP sat, pa je kod važio predugo ili
  prekratko kada PHP i baza imaju različitu vremensku zonu.
- `resetPassword()` troši kod tek nakon promjene lozinke; odbijena lozinka
  ostavlja kod važećim.
- Prijava sa nepostojećim emailom traje približno kao i sa pogrešnom
  lozinkom, da vrijeme odgovora ne otkriva da li nalog postoji.
- `SessionGuard` mijenja ID sesije pri prijavi i pri prijavi iz kolačića, i
  za `MemcachedSession`. `MemcachedSession` produžava i rok kolačića, ne samo
  TTL u Memcachedu.

### Novo

- `database/schema.sql` (nova instalacija) i
  `database/upgrade-from-cartalyst.sql` (nadogradnja Cartalyst Sentinel 2 baze).
- `UserExistsException` (podklasa `\InvalidArgumentException`) za zauzet email
  u `register()` / `update()`, umjesto sirovog `PDOException`.
- `removeExpired()` u `PersistenceRepositoryInterface` i
  `PdoThrottleRepositoryLog`.
- Opcije `persistences.expires_minutes` i `throttle.window_minutes` (i za
  strategiju `stateful`).
- `SessionInterface::regenerate()`.
- `Sentinel` prima opcioni `HasherInterface` kao posljednji argument
  konstruktora; `SentinelBootstrapper` ga prosljeđuje sam.

### Promjene ponašanja

- Novi reset kod poništava ranije neiskorištene kodove istog korisnika.
- Reset i aktivacioni kodovi se u bazi čuvaju kao SHA-256.
- Događaji `sentinel.activated` (iz `activate()`) i `sentinel.password.reset`
  nose `[UserInterface]` umjesto `[userId]`, kao i ostali događaji.
- Podrazumijevani `checkpoints` su `['activation']` (ranije
  `['activation', 'throttle']`).
- Strategija `stateful`: ban ne ističe, a poruka upućuje korisnika na
  administratora.
- `PdoRoleRepository` kešira role korisnika po instanci, pa `can()` i
  `inRole()` ne idu u bazu pri svakoj provjeri; izmjene kroz repozitorij
  prazne keš.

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
