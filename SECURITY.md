# Sigurnosna politika

## Podržane verzije

Ispravke sigurnosnih propusta izlaze samo za posljednje izdanje serije 1.x.

| Verzija | Podržana |
|---------|----------|
| 1.2.x   | da       |
| < 1.2   | ne       |

## Prijava ranjivosti

Ranjivost se ne prijavljuje kroz javni issue, pull request ni discussions.

Prijava ide privatno, preko GitHuba: kartica **Security** u repozitoriju, pa
**Report a vulnerability**
(<https://github.com/crvenizmaj/sentinel-auth/security/advisories/new>).
Prijave na engleskom su dobrodošle.

Prijava treba da sadrži:

- verziju paketa i PHP-a,
- bazu (MySQL ili MariaDB) i njenu verziju, ako je bitna,
- konfiguraciju na koju se propust odnosi (na primjer `throttle_strategy`,
  sesija, checkpointi),
- opis propusta i šta napadač njime postiže,
- korake ili kod kojim se propust ponavlja,
- da li želite da budete navedeni kao prijavilac u GitHub Security Advisory,
  i pod kojim imenom ili GitHub nalogom.

Prijem potvrđujemo u roku od 7 dana. Kada je ispravka objavljena, propust se
opisuje u GitHub Security Advisory, uz navođenje prijavioca ako to želi.

## Reporting a vulnerability (English)

Please do not report vulnerabilities through public issues, pull requests or
discussions.

Report them privately through GitHub: open the **Security** tab of this
repository and choose **Report a vulnerability**
(<https://github.com/crvenizmaj/sentinel-auth/security/advisories/new>).
Reports in English are welcome.

Please include:

- the package version and PHP version,
- the database (MySQL or MariaDB) and its version, if relevant,
- the configuration involved (for example `throttle_strategy`, session
  handler, checkpoints),
- a description of the vulnerability and what an attacker can achieve with it,
- steps or code that reproduce the issue,
- whether you would like to be credited as the reporter in the GitHub Security
  Advisory, and if so, under which name or GitHub account.

We will acknowledge your report within 7 days. Once a fix is released, the
vulnerability is described in a GitHub Security Advisory, crediting the
reporter if they wish.
