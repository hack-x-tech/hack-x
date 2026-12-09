# Render build context is backend/ (rootDir: backend).
FROM php:8.4-apache

RUN apt-get update && apt-get install -y --no-install-recommends \
        unzip git libsqlite3-dev sqlite3 libonig-dev libxml2-dev \
    && docker-php-ext-install pdo pdo_sqlite mbstring xml \
    && a2enmod rewrite \
    && rm -rf /var/lib/apt/lists/*

COPY --from=composer:2 /usr/bin/composer /usr/bin/composer

WORKDIR /var/www/html

# Create Laravel's writable runtime directories before Composer runs its
# Laravel post-autoload scripts (package:discover writes to bootstrap/cache).
RUN mkdir -p storage/framework/cache storage/framework/sessions storage/framework/views bootstrap/cache database \
    && chmod -R ug+rwX storage bootstrap/cache database

# No composer.lock is committed yet. Composer resolves and writes a lockfile
# during this image build; commit a lockfile later for fully reproducible builds.
COPY composer.json ./
RUN composer install --no-dev --no-scripts --no-interaction --prefer-dist --no-autoloader

COPY . .

RUN composer dump-autoload --optimize --no-dev \
    && chown -R www-data:www-data storage bootstrap/cache database \
    && cp docker/000-default.conf /etc/apache2/sites-available/000-default.conf \
    && chmod +x docker/entrypoint.sh

EXPOSE 80
ENTRYPOINT ["docker/entrypoint.sh"]
