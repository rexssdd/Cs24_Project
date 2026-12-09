# CoolMaster AI-Assisted Security Assessment

Laravel application for authorized CoolMaster security assessment, findings verification, Nmap/ZAP evidence import, AI advisory analysis, and report generation.

## Local setup

```powershell
composer install
copy .env.example .env
php artisan key:generate
php artisan migrate
npm install
npm run build
php artisan serve
```

Set `APP_PASSWORD` to a strong password. Set `OPENAI_API_KEY` to enable external AI analysis; if omitted, the application uses a local deterministic advisory assistant.

## Render and Supabase

Use the included `Dockerfile` and `render.yaml`.

Set `DATABASE_URL` to the Supabase PostgreSQL connection URI, `APP_KEY` to a Laravel application key, and `APP_PASSWORD` to a strong assessor password.

This implementation imports exported Nmap and ZAP evidence. Direct execution is intentionally not exposed from the web UI.
