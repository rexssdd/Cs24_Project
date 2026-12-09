FROM php:8.5-cli

RUN apt-get update && apt-get install -y git unzip libpq-dev libonig-dev libxml2-dev libzip-dev nmap && docker-php-ext-install pdo_pgsql pdo_mysql mbstring xml zip

COPY --from=composer:2 /usr/bin/composer /usr/bin/composer
COPY . /var/www/html
WORKDIR /var/www/html

RUN composer install --no-dev --optimize-autoloader --no-interaction
RUN php artisan config:cache && php artisan route:cache && php artisan view:cache

EXPOSE 10000
CMD php artisan migrate --force && php artisan serve --host=0.0.0.0 --port=10000
