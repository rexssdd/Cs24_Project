# CoolMaster AI-Assisted Security Assessment Platform

A local, authorized-assessment workspace based on the CoolMaster Deliverable 1 proposal.

## Features

- Register authorized targets and assessment scope
- Create findings and record manual verification decisions
- Import OWASP ZAP JSON exports and Nmap normal text output
- Generate local, non-networked AI advisory interpretations and remediation drafts
- Redact credentials, email addresses, and common Philippine phone numbers before storage
- Produce a printable HTML/PDF assessment report

## Setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`.

For password protection, set `APP_PASSWORD` before starting the application.

## Render and Supabase deployment

1. Create a Supabase PostgreSQL database and copy its connection string.
2. In Render, create a Python web service from this repository.
3. Set `DATABASE_URL` to the Supabase PostgreSQL URI.
4. Set `SECRET_KEY` and `APP_PASSWORD` to strong random values.
5. Optionally set `OPENAI_API_KEY` and `OPENAI_MODEL`.
6. Leave `ENABLE_TOOL_EXECUTION=false` unless the application runs on a private assessor VM with Nmap.

The included `render.yaml` provides the Render service configuration.

## Safety

This application does not execute Nmap or ZAP scans. Import exports only from an isolated, written-authorized CoolMaster test environment. AI results are advisory and must be confirmed or rejected by a human assessor.

## Nmap import

Use a normal text export containing open TCP service lines, for example:

```text
80/tcp open http
443/tcp open ssl/https
```

## ZAP import

Import ZAP JSON report output. The parser supports a ZAP alerts array or a standard report containing `site[].alerts`.
