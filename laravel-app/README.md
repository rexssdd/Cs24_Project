# CoolMaster AI-Assisted Security Assessment

Laravel application for authorized CoolMaster security assessment with live passive HTTPS checks, findings verification, AI advisory analysis, and report generation.

## Local setup

Run these commands from the Laravel project directory (`C:\projects\Cs24_Project\laravel-app`):

```powershell
composer install
copy .env.example .env
php artisan key:generate
php artisan migrate
npm install
npm run build
php artisan serve
```

If PowerShell says `composer` is not recognized, restart the VS Code terminal. Composer is installed at `C:\ProgramData\ComposerSetup\bin\composer.bat` in this environment; you can call it directly:

```powershell
& 'C:\ProgramData\ComposerSetup\bin\composer.bat' install
```

Set `APP_PASSWORD` to a strong password. Set `GROQ_API_KEY` in your local `.env` to enable finding advisories and executive assessment summaries. The default `GROQ_MODEL` is `openai/gpt-oss-120b`. The application uses local guidance when the key is absent or Groq cannot return a usable response.

Open a saved finding to submit a reviewed evidence excerpt. From **Assessment report**, select a target to generate an executive summary and approve it for export. Live scans and PDF export work without Groq. Run `php artisan migrate` after upgrading to add the saved advisories and category evidence fields.

## Render and Supabase

Use the included `Dockerfile` and `render.yaml`.

Set `DATABASE_URL` to the Supabase PostgreSQL connection URI, `APP_KEY` to a Laravel application key, and `APP_PASSWORD` to a strong assessor password.

To enable live advisory analysis on Render, set `GROQ_API_KEY` in the service's environment settings and redeploy.

After upgrading, run `php artisan migrate` to enable per-scan results. Open **Website scans & scope**, register the authorized public HTTPS URL, then select **Run website scan**. The app sends one certificate-verified HEAD request to the registered URL and port. It displays the response status in **HTTPS connection results** and observations from the sampled response in **OWASP-aligned passive alerts**. Open an alert to confirm or reject it and record the reason. **View findings** includes earlier observations. Redirects, private addresses, and excluded paths are blocked.

For a synthetic rehearsal, run `php artisan db:seed` in a local demonstration database. Use only the real authorized target and collected assessment evidence for the final submission.
