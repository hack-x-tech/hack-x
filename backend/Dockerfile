# Build context for this Dockerfile is the backend/ folder itself
# (Render: rootDir: backend). Produces a single container that installs
# PHP deps, serves Laravel's public/ via Apache, and runs migrations on
# every start so a fresh deploy's SQLite file is always in sync.

FROM php:8.4-apache

RUN apt-get update && apt-get install -y --no-install-recommends \
        unzip git libsqlite3-dev sqlite3 \
    && docker-php-ext-install pdo pdo_sqlite \
    && a2enmod rewrite \
    && rm -rf /var/lib/apt/lists/*

COPY --from=composer:2 /usr/bin/composer /usr/bin/composer

WORKDIR /var/www/html

# Installed from composer.json alone first so this layer is cached
# whenever only application code changes, not dependencies.
COPY composer.json ./
RUN composer install --no-dev --no-scripts --no-interaction --prefer-dist --ignore-platform-reqs --no-autoloader

COPY . .

RUN composer dump-autoload --optimize --no-dev \
    && mkdir -p storage/framework/cache storage/framework/sessions storage/framework/views bootstrap/cache database \
    && chown -R www-data:www-data storage bootstrap/cache database \
    && cp docker/000-default.conf /etc/apache2/sites-available/000-default.conf \
    && chmod +x docker/entrypoint.sh

EXPOSE 80
ENTRYPOINT ["docker/entrypoint.sh"]
