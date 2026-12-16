-- =====================================================================
-- crvenizmaj/sentinel-auth - šema za novu instalaciju
-- =====================================================================
--
-- MySQL 8.0+ (ili MariaDB 10.5+). Pokreće se jednom, nad praznom bazom.
-- Za bazu koja već ima Cartalyst Sentinel 2 tabele koristi se
-- upgrade-from-cartalyst.sql, a ne ova datoteka.
--
-- Konfiguracija biblioteke za ovu šemu:
--   'has_email_ci'      => false,     // true samo uz kolonu email_ci (vidi users)
--   'throttle_strategy' => 'log',     // ili 'stateful' - tabela throttle podržava obje
--
-- Napomene:
--   - VARCHAR(191) za indeksirane tekstualne kolone (utf8mb4 limit dužine indeksa).
--   - Vremena su DATETIME(6); biblioteka ih upisuje i poredi satom baze (NOW(6)).
--   - Kodovi (persistences, activations, reminders) su 64 hex karaktera i u bazi se
--     čuvaju kao SHA-256: reset i aktivacioni kao 64 hex karaktera, persistence
--     kao 'sha256:' + 64 hex karaktera.
-- =====================================================================

CREATE TABLE `users` (
    `id`          INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `email`       VARCHAR(191) NOT NULL,
    -- Za 'has_email_ci' => true dodati i (bez komentara):
    -- `email_ci` VARCHAR(191) GENERATED ALWAYS AS (LOWER(`email`)) STORED,
    -- UNIQUE KEY `uq_email_ci` (`email_ci`),
    `password`    VARCHAR(255) NOT NULL,
    `permissions` TEXT NULL,
    `last_login`  DATETIME(6) NULL DEFAULT NULL,
    `first_name`  VARCHAR(100) NULL DEFAULT NULL,
    `last_name`   VARCHAR(100) NULL DEFAULT NULL,
    `created_at`  DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    `updated_at`  DATETIME(6) NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_email` (`email`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `roles` (
    `id`          INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `slug`        VARCHAR(191) NOT NULL,
    `name`        VARCHAR(191) NOT NULL,
    `permissions` TEXT NULL,
    `created_at`  DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    `updated_at`  DATETIME(6) NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_slug` (`slug`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `role_users` (
    `user_id`    INT UNSIGNED NOT NULL,
    `role_id`    INT UNSIGNED NOT NULL,
    `created_at` DATETIME NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` DATETIME NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`user_id`, `role_id`),
    KEY `idx_ru_role` (`role_id`),
    CONSTRAINT `fk_ru_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE,
    CONSTRAINT `fk_ru_role` FOREIGN KEY (`role_id`) REFERENCES `roles` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `persistences` (
    `id`         INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id`    INT UNSIGNED NOT NULL,
    `code`       VARCHAR(191) NOT NULL,
    `created_at` DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    `updated_at` DATETIME(6) NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_pers_code` (`code`),
    KEY `idx_pers_user` (`user_id`),
    CONSTRAINT `fk_pers_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `activations` (
    `id`           INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id`      INT UNSIGNED NOT NULL,
    `code`         VARCHAR(191) NOT NULL,
    `completed`    TINYINT(1) NOT NULL DEFAULT 0,
    `completed_at` DATETIME(6) NULL DEFAULT NULL,
    `created_at`   DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    `updated_at`   DATETIME(6) NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_act_code` (`code`),
    KEY `idx_act_user_completed` (`user_id`, `completed`),
    CONSTRAINT `fk_act_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `reminders` (
    `id`           INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id`      INT UNSIGNED NOT NULL,
    `code`         VARCHAR(191) NOT NULL,
    `completed`    TINYINT(1) NOT NULL DEFAULT 0,
    `completed_at` DATETIME(6) NULL DEFAULT NULL,
    `created_at`   DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    `updated_at`   DATETIME(6) NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_rem_code` (`code`),
    KEY `idx_rem_user_completed` (`user_id`, `completed`),
    CONSTRAINT `fk_rem_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Strategija 'log' upisuje red po promašaju (type = 'login_failed' ili 'ban')
-- i koristi samo type, user_id, ip i created_at. Strategija 'stateful' drži
-- jedan red po nivou (type = 'global', 'ip' ili 'user') sa brojačem u
-- kolonama attempts..suspended_at. user_id namjerno nema strani ključ: red o
-- promašaju ostaje i kada se korisnik obriše.
CREATE TABLE `throttle` (
    `id`              INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id`         INT UNSIGNED NULL DEFAULT NULL,
    `type`            VARCHAR(32) NOT NULL,
    `ip`              VARCHAR(46) NULL DEFAULT NULL,
    `attempts`        INT UNSIGNED NOT NULL DEFAULT 0,
    `suspended`       TINYINT(1) NOT NULL DEFAULT 0,
    `banned`          TINYINT(1) NOT NULL DEFAULT 0,
    `last_attempt_at` DATETIME(6) NULL DEFAULT NULL,
    `suspended_at`    DATETIME(6) NULL DEFAULT NULL,
    `created_at`      DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    `updated_at`      DATETIME(6) NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (`id`),
    KEY `idx_thr_user` (`user_id`),
    KEY `idx_thr_ip` (`ip`),
    KEY `idx_thr_type_time` (`type`, `created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
