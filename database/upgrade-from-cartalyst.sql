-- =====================================================================
-- crvenizmaj/sentinel-auth - nadogradnja sa Cartalyst Sentinel 2 šeme
-- =====================================================================
--
-- Polazište: tabele koje pravi Cartalyst Sentinel 2 migracija
-- (2014_07_02_230147_migration_cartalyst_sentinel). MySQL 8.0+.
--
-- Prije pokretanja:
--   1. Napraviti backup baze.
--   2. Pokrenuti jednom. Skripta nije idempotentna: drugo pokretanje pada na
--      "Duplicate column" / "Duplicate key name" i ništa ne mijenja.
--
-- Šta skripta radi - samo dodaje, ništa ne briše i ne mijenja tip postojećih
-- kolona, pa aplikacije koje i dalje koriste Cartalyst Sentinel nad istom
-- bazom rade bez izmjena:
--   - throttle: kolone za strategiju 'stateful' i indekse za strategiju 'log';
--   - users: podrazumijevano vrijeme za created_at/updated_at (Cartalyst ih
--     upisuje sam, biblioteka ih prepušta bazi);
--   - indekse koje koriste upiti biblioteke.
--
-- Konfiguracija biblioteke nakon nadogradnje:
--   'has_email_ci'      => false,
--   'throttle_strategy' => 'stateful',   // ili 'log' - obje rade nad ovom tabelom
--
-- Šta treba znati dok Cartalyst aplikacije rade nad istom bazom:
--   - Prijave, reset i aktivacioni linkovi nisu zajednički: Cartalyst pravi
--     32-znakovne kodove, a biblioteka 64-znakovne (reset i aktivacione čuva
--     kao SHA-256). Korisnik se u aplikaciju na biblioteci prijavljuje ponovo.
--   - Lozinke jesu zajedničke: biblioteka pri prijavi bcrypt hash prepisuje u
--     Argon2id, a Cartalyst ga i dalje provjerava kroz password_verify().
--   - Throttle se ne broji zajedno: Cartalyst upisuje red po pokušaju, a
--     biblioteka ('stateful') drži jedan red po nivou sa brojačem.
--   - Završene aktivacije (completed = 1) važe i za biblioteku.
-- =====================================================================

-- ---------------------------------------------------------------------
-- throttle
-- ---------------------------------------------------------------------
ALTER TABLE `throttle`
    ADD COLUMN `attempts`        INT UNSIGNED NOT NULL DEFAULT 0 AFTER `ip`,
    ADD COLUMN `suspended`       TINYINT(1) NOT NULL DEFAULT 0 AFTER `attempts`,
    ADD COLUMN `banned`          TINYINT(1) NOT NULL DEFAULT 0 AFTER `suspended`,
    ADD COLUMN `last_attempt_at` TIMESTAMP NULL DEFAULT NULL AFTER `banned`,
    ADD COLUMN `suspended_at`    TIMESTAMP NULL DEFAULT NULL AFTER `last_attempt_at`,
    ADD KEY `idx_thr_ip` (`ip`),
    ADD KEY `idx_thr_type_time` (`type`, `created_at`);

-- ---------------------------------------------------------------------
-- users
-- ---------------------------------------------------------------------
ALTER TABLE `users`
    MODIFY `created_at` TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
    MODIFY `updated_at` TIMESTAMP NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP;

-- ---------------------------------------------------------------------
-- indeksi za upite po korisniku
-- ---------------------------------------------------------------------
ALTER TABLE `persistences`
    ADD KEY `idx_pers_user` (`user_id`);

ALTER TABLE `activations`
    ADD KEY `idx_act_user_completed` (`user_id`, `completed`);

ALTER TABLE `reminders`
    ADD KEY `idx_rem_user_completed` (`user_id`, `completed`);

-- =====================================================================
-- Opciono, tek kada nijedna aplikacija više ne koristi Cartalyst Sentinel
-- =====================================================================
--
-- Strani ključevi (prije njih obrisati redove čiji korisnik ne postoji):
--
--   DELETE p FROM `persistences` p LEFT JOIN `users` u ON u.id = p.user_id WHERE u.id IS NULL;
--   DELETE a FROM `activations`  a LEFT JOIN `users` u ON u.id = a.user_id WHERE u.id IS NULL;
--   DELETE r FROM `reminders`    r LEFT JOIN `users` u ON u.id = r.user_id WHERE u.id IS NULL;
--   DELETE x FROM `role_users`   x LEFT JOIN `users` u ON u.id = x.user_id WHERE u.id IS NULL;
--   DELETE x FROM `role_users`   x LEFT JOIN `roles` r ON r.id = x.role_id WHERE r.id IS NULL;
--
--   ALTER TABLE `persistences` ADD CONSTRAINT `fk_pers_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE;
--   ALTER TABLE `activations`  ADD CONSTRAINT `fk_act_user`  FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE;
--   ALTER TABLE `reminders`    ADD CONSTRAINT `fk_rem_user`  FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE;
--   ALTER TABLE `role_users`   ADD CONSTRAINT `fk_ru_user`   FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE,
--                              ADD CONSTRAINT `fk_ru_role`   FOREIGN KEY (`role_id`) REFERENCES `roles` (`id`) ON DELETE CASCADE;
--
-- Stari Cartalyst redovi u throttle (biblioteka ih ne čita; 'stateful' koristi
-- samo redove koje sama vodi):
--
--   DELETE FROM `throttle` WHERE `attempts` = 0 AND `last_attempt_at` IS NULL;
--
-- Neiskorišteni Cartalyst kodovi (32 znaka), koje biblioteka ionako ne prihvata
-- (persistence kodovi biblioteke su 'sha256:' + 64 znaka, a do verzije 1.2.x
-- 64 znaka u čistom obliku):
--
--   DELETE FROM `persistences` WHERE CHAR_LENGTH(`code`) NOT IN (64, 71);
--   DELETE FROM `reminders`    WHERE `completed` = 0 AND CHAR_LENGTH(`code`) <> 64;
--   DELETE FROM `activations`  WHERE `completed` = 0 AND CHAR_LENGTH(`code`) <> 64;
