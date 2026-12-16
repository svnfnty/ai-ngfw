FROM php:8.4-cli-alpine

RUN apk add --no-cache postgresql-dev sqlite-dev \
    && docker-php-ext-install pdo_pgsql pdo_sqlite

WORKDIR /var/www/html
COPY backend/laravel /var/www/html

RUN rm -f /var/www/html/.env /var/www/html/database/database.sqlite \
    && mkdir -p storage/framework/sessions storage/framework/views storage/framework/cache bootstrap/cache

EXPOSE 8080

CMD ["sh", "-c", "php artisan migrate --force && php artisan db:seed --force && exec php -d variables_order=EGPCS artisan serve --host=0.0.0.0 --port=8080"]
