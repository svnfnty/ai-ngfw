FROM php:8.4-cli-alpine

RUN apk add --no-cache libxml2-dev oniguruma-dev postgresql-dev sqlite-dev unzip \
    && docker-php-ext-install dom mbstring pdo_pgsql pdo_sqlite

COPY --from=composer:2 /usr/bin/composer /usr/local/bin/composer

WORKDIR /var/www/html
COPY backend/laravel /var/www/html

RUN rm -f /var/www/html/.env /var/www/html/database/database.sqlite \
    && mkdir -p storage/framework/sessions storage/framework/views storage/framework/cache bootstrap/cache \
    && composer install --no-dev --no-interaction --prefer-dist --no-progress --optimize-autoloader

EXPOSE 8080

CMD ["sh", "-c", "php artisan migrate --force && php artisan db:seed --force && exec php -d variables_order=EGPCS artisan serve --host=0.0.0.0 --port=8080"]
