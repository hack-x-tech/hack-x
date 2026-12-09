# Build context for this Dockerfile is backend/ (Render rootDir: backend).
# Installs Laravel's required PHP extensions, serves public/ with Apache,
# and runs database migrations when the container starts.

FROM php:8.4-apache

RUN apt-get update && apt-get install -y --no-install-recommends \
        unzip git libsqlite3-dev sqlite3 libonig-dev libxml2-dev \
    && docker-php-ext-install pdo pdo_sqlite mbstring xml \
    && a2enmod rewrite \
    && rm -rf /var/lib/apt/lists/*

COPY --from=composer:2 /usr/bin/composer /usr/bin/composer

WORKDIR /var/www/html

# Install dependencies before copying the app for better Docker layer caching.
COPY composer.json composer.lock ./
RUN composer install --no-dev --no-scripts --no-interaction --prefer-dist --no-autoloader

COPY . .

RUN composer dump-autoload --optimize --no-dev \
    && mkdir -p storage/framework/cache storage/framework/sessions storage/framework/views bootstrap/cache database \
    && chown -R www-data:www-data storage bootstrap/cache database \
    && cp docker/000-default.conf /etc/apache2/sites-available/000-default.conf \
    && chmod +x docker/entrypoint.sh

EXPOSE 80
ENTRYPOINT ["docker/entrypoint.sh"]
