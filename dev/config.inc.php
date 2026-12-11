<?php

// PASSKEYS-DEV-INSTANCE — throwaway config for the local Docker test instance
// (start.sh) and the CI run (ci.sh), which copy it over the test installation's
// config/config.inc.php; a real installation's config is never read. Nothing
// here is a real secret. The defaults are the Docker instance's; ci.sh sets
// PASSKEYS_DEV_DIR and the mail hosts through the environment.

$config = [];

$dir = getenv('PASSKEYS_DEV_DIR') ?: '/work';

// Database: SQLite in the installation's temp/, recreated on every start
$config['db_dsnw'] = 'sqlite:///' . $dir . '/temp/passkeys-dev.db?mode=0646';

// GreenMail (authentication enabled, accounts defined in compose.yaml)
$config['imap_host'] = getenv('PASSKEYS_DEV_IMAP') ?: 'mailhost:3143';
$config['smtp_host'] = getenv('PASSKEYS_DEV_SMTP') ?: 'mailhost:3025';
$config['smtp_user'] = '%u';
$config['smtp_pass'] = '%p';

// 24 characters, dev-only
$config['des_key'] = 'passkeys-dev-only-key-24';

$config['skin'] = getenv('PASSKEYS_DEV_SKIN') ?: 'elastic';
$config['plugins'] = ['passkeys'];

// logs/userlogins: what fail2ban would read
$config['log_logins'] = true;

$config['temp_dir'] = $dir . '/temp/';
$config['log_dir'] = $dir . '/logs/';
$config['create_default_folders'] = true;
$config['product_name'] = 'Passkeys dev';
$config['enable_installer'] = false;
