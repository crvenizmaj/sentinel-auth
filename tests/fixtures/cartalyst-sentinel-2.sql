-- Šema koju pravi Cartalyst Sentinel 2 migracija
-- (2014_07_02_230147_migration_cartalyst_sentinel), kako je Illuminate 5.5
-- generiše za MySQL. Polazište za test database/upgrade-from-cartalyst.sql.

create table `activations` (`id` int unsigned not null auto_increment primary key, `user_id` int unsigned not null, `code` varchar(255) not null, `completed` tinyint(1) not null default '0', `completed_at` timestamp null, `created_at` timestamp null, `updated_at` timestamp null) default character set utf8mb4 collate utf8mb4_unicode_ci engine = InnoDB;

create table `persistences` (`id` int unsigned not null auto_increment primary key, `user_id` int unsigned not null, `code` varchar(255) not null, `created_at` timestamp null, `updated_at` timestamp null) default character set utf8mb4 collate utf8mb4_unicode_ci engine = InnoDB;
alter table `persistences` add unique `persistences_code_unique`(`code`);

create table `reminders` (`id` int unsigned not null auto_increment primary key, `user_id` int unsigned not null, `code` varchar(255) not null, `completed` tinyint(1) not null default '0', `completed_at` timestamp null, `created_at` timestamp null, `updated_at` timestamp null) default character set utf8mb4 collate utf8mb4_unicode_ci engine = InnoDB;

create table `roles` (`id` int unsigned not null auto_increment primary key, `slug` varchar(255) not null, `name` varchar(255) not null, `permissions` text null, `created_at` timestamp null, `updated_at` timestamp null) default character set utf8mb4 collate utf8mb4_unicode_ci engine = InnoDB;
alter table `roles` add unique `roles_slug_unique`(`slug`);

create table `role_users` (`user_id` int unsigned not null, `role_id` int unsigned not null, `created_at` timestamp null, `updated_at` timestamp null) default character set utf8mb4 collate utf8mb4_unicode_ci engine = InnoDB;
alter table `role_users` add primary key `role_users_user_id_role_id_primary`(`user_id`, `role_id`);

create table `throttle` (`id` int unsigned not null auto_increment primary key, `user_id` int unsigned null, `type` varchar(255) not null, `ip` varchar(255) null, `created_at` timestamp null, `updated_at` timestamp null) default character set utf8mb4 collate utf8mb4_unicode_ci engine = InnoDB;
alter table `throttle` add index `throttle_user_id_index`(`user_id`);

create table `users` (`id` int unsigned not null auto_increment primary key, `email` varchar(255) not null, `password` varchar(255) not null, `permissions` text null, `last_login` timestamp null, `first_name` varchar(255) null, `last_name` varchar(255) null, `created_at` timestamp null, `updated_at` timestamp null) default character set utf8mb4 collate utf8mb4_unicode_ci engine = InnoDB;
alter table `users` add unique `users_email_unique`(`email`);
