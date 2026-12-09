#!/bin/sh
# Container entrypoint: adapt Apache to whatever $PORT the host assigns
# (Render, Railway, Fly.io all set this instead of a fixed 80), make sure
# the app has a key and a database file, bring migrations up to date,
# then hand off to Apache in the foreground so the container stays up.
set -e

PORT="${PORT:-80}"
sed -i "s/Listen 80/Listen ${PORT}/" /etc/apache2/ports.conf
sed -i "s/:80>/:${PORT}>/" /etc/apache2/sites-available/000-default.conf

cd /var/www/html

if [ ! -f .env ]; then
    cp .env.example .env
fi
if ! grep -q "^APP_KEY=base64" .env 2>/dev/null; then
    php artisan key:generate --force
fi

mkdir -p database
touch database/database.sqlite

# Apache serves Laravel as www-data. SQLite needs write access to both the
# database file and its parent directory (for journal/WAL files).
chown -R www-data:www-data database
chmod 775 database
chmod 664 database/database.sqlite

php artisan migrate --force

exec apache2-foreground
