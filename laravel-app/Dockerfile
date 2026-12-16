FROM node:22-alpine AS frontend
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM composer:2 AS dependencies
WORKDIR /app
COPY . .
RUN composer install --no-dev --prefer-dist --no-interaction --optimize-autoloader

FROM ghcr.io/zaproxy/zaproxy:stable AS zap

FROM php:8.5-apache
ENV PORT=10000
RUN apt-get update \
    && apt-get install -y --no-install-recommends libpq-dev libonig-dev libxml2-dev libzip-dev libicu-dev default-jre-headless python3 python3-pip supervisor xvfb \
    && docker-php-ext-install pdo_pgsql mbstring xml zip intl \
    && pip3 install --break-system-packages --no-cache-dir zaproxy pyyaml \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /var/www/html
COPY --from=dependencies /app /var/www/html
COPY --from=frontend /app/public/build /var/www/html/public/build
COPY --from=zap /zap /zap
COPY docker/assessment.conf /etc/apache2/sites-available/000-default.conf
COPY docker/supervisord.conf /etc/supervisor/conf.d/assessment.conf

RUN printf '%s\n' 'Listen 0.0.0.0:${PORT}' > /etc/apache2/ports.conf \
    && a2enmod rewrite \
    && php artisan view:cache \
    && mkdir -p /zap/wrk /tmp/zap-home \
    && chown -R www-data:www-data /zap/wrk /tmp/zap-home \
    && chown -R www-data:www-data storage bootstrap/cache \
    && apache2ctl configtest

EXPOSE 10000
CMD ["sh", "-c", "php artisan migrate --force --no-interaction && exec supervisord -n -c /etc/supervisor/supervisord.conf"]
