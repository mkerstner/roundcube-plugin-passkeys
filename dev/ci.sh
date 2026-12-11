#!/bin/sh
# Installs this plugin into an unpacked Roundcube release (its "complete"
# tarball) and serves it for dev/e2e.mjs, as .github/workflows/e2e.yml does.
# It writes the installation's config/config.inc.php (a copy of
# dev/config.inc.php), so it refuses a directory that already has one: never
# point it at a real installation.
#
#   dev/ci.sh <roundcube-dir> [port]
#
# PASSKEYS_DEV_IMAP / PASSKEYS_DEV_SMTP name the GreenMail server (default
# localhost:3143 / localhost:3025), with the accounts from dev/compose.yaml;
# PASSKEYS_DEV_BIND the address to serve on (default 127.0.0.1).
set -eu

PLUGIN=$(cd "$(dirname "$0")/.." && pwd)
RC=$(cd "$1" && pwd)
PORT=${2:-8766}
export PASSKEYS_DEV_DIR="$RC"
export PASSKEYS_DEV_IMAP="${PASSKEYS_DEV_IMAP:-localhost:3143}"
export PASSKEYS_DEV_SMTP="${PASSKEYS_DEV_SMTP:-localhost:3025}"

cd "$RC"
if [ -e config/config.inc.php ]; then
    echo "refusing: $RC already has a config/config.inc.php" >&2
    exit 1
fi

# The plugin, without its development files
mkdir -p plugins/passkeys
(cd "$PLUGIN" && tar -cf - --exclude=./dev --exclude=./.git --exclude=./.github .) | tar -xf - -C plugins/passkeys

# lbuchs/webauthn on Roundcube's autoloader, as in the README's manual installation
if [ ! -d vendor/lbuchs/webauthn ]; then
    [ -f composer.json ] || cp composer.json-dist composer.json
    composer config --no-plugins allow-plugins.roundcube/plugin-installer true
    composer require --no-interaction --no-progress --update-no-dev lbuchs/webauthn:^2.2
fi

cp "$PLUGIN/dev/config.inc.php" config/config.inc.php
mkdir -p temp logs
rm -f temp/passkeys-dev.db

# The SQLite driver creates Roundcube's schema in a new database; then the
# plugin's tables, as the plugin installer does, and any migrations.
php bin/initdb.sh --dir=plugins/passkeys/SQL
php bin/updatedb.sh --package=passkeys --dir=plugins/passkeys/SQL

VERSION=$(sed -n "s/.*RCMAIL_VERSION., .\([^']*\).*/\1/p" program/include/iniset.php)
echo "passkeys-ci: Roundcube $VERSION on PHP $(php -r 'echo PHP_VERSION;'), serving on :$PORT"
cd public_html
exec php -d error_reporting=-1 -S "${PASSKEYS_DEV_BIND:-127.0.0.1}:$PORT"
