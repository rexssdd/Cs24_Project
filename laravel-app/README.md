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

From **Assessment report**, select a target to generate an executive summary and approve it for export. Live scans and PDF export work without Groq. Run `php artisan migrate` after upgrading to add the saved advisories and category evidence fields.

## Render and Supabase

Use the included `Dockerfile` and `render.yaml`.

Set `DATABASE_URL` to the Supabase PostgreSQL connection URI, `APP_KEY` to a Laravel application key, and `APP_PASSWORD` to a strong assessor password.

To enable live advisory analysis on Render, set `GROQ_API_KEY` in the service's environment settings and redeploy.

**Run OWASP** uses the official ZAP stable runtime packaged in the app's Docker image and a database-queue worker that runs alongside Apache. No external ZAP API URL/key, separate Render worker, Desktop session, or persistent daemon service is required. The baseline script starts a temporary ZAP process for each queued scan, then exits when that scan finishes. The scan spiders for up to two minutes, limits crawl fan-out to 80 child URLs per node, waits up to five minutes for startup and passive processing at each stage, and imports up to 1,000 in-scope alert instances. Active scan rules are not run. The same Render container handles web requests and scans, so scans consume its memory and CPU; the app allows only one ZAP Baseline run at a time.

After upgrading, run `php artisan migrate` to enable per-scan results and the database queue. In **Website scans & scope**, register the authorized public HTTPS URL. **Run connection check** records the port, HTTP version and status, TLS verification, redirects received, and time to first byte. **Run OWASP** queues a ZAP Baseline traditional spider in a target-specific context, then imports passive alerts whose URLs remain inside the registered host, port, path, and exclusions. A ZAP Baseline scan is passive-only; no alerts does not establish that the target has no vulnerabilities and is not a full active ZAP assessment.

The single-response passive assessment remains available internally for local validation; its checks include response headers, cookie attributes, and up to 64 KiB of HTML.

**Run Nmap-style port check** makes one TCP connect attempt per port explicitly listed in the target’s permitted ports (maximum 16). It does not scan ranges, identify service versions, or send protocol or exploit probes. Potentially sensitive open ports are saved as unverified **Needs Review** findings; a reachable port alone does not establish a vulnerability. Use **Scope details** to update an existing target’s port list, and provide current authorization and owner-approval references. List only ports covered by recorded authorization. These checks use the hosted Render service’s network path, which may differ from an assessor’s network.

The connection check automatically sends its HTTP status, protocol, port, and TLS verification result to Groq when `GROQ_API_KEY` is configured. The results table labels the interpretation’s source and shows local guidance if Groq is unavailable.

The passive scan automatically creates and reviews alerts. When Groq is configured, the app sends a batch of the scan’s predefined observations for interpretation, suggested remediation, verification guidance, and suggested severity. The **Alerts & verification** page shows every recorded alert and its review source. The assessor adds notes and saves the final verification status. Confirmed alerts enter the confirmed section of the report.

## Local HTTP demo

Run your demo website on loopback port **3000**, **5000**, **5173**, **8000**, or **8080**. Start the assessor app separately with `php artisan serve --host=127.0.0.1 --port=8001`. With `APP_ENV=local`, open **Register a target** and pick the port under **Local demo ports** to fill the URL and permitted port. Enter the authorization details and register the target. Both checks use the selected endpoint. The plaintext demo skips HTTPS-only checks. Use the same host and network environment for both apps.

For a synthetic rehearsal, run `php artisan db:seed` in a local demonstration database. Use only the real authorized target and collected assessment evidence for the final submission.
