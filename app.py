import ipaddress
import json
import os
import re
import socket
import subprocess
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests
from flask import Flask, jsonify, redirect, render_template, request, session
from functools import wraps
from flask_sqlalchemy import SQLAlchemy


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_URL = os.getenv("DATABASE_URL") or os.getenv("SUPABASE_DB_URL")
if DATABASE_URL and DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = DATABASE_URL or "sqlite:///coolmaster.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "development-only-change-me")
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024

db = SQLAlchemy(app)


class Target(db.Model):
    __tablename__ = "targets"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(150), nullable=False)
    url = db.Column(db.String(500), nullable=False)
    host = db.Column(db.String(255), nullable=False)
    permitted_ports = db.Column(db.String(500), nullable=False, default="")
    authorization_ref = db.Column(db.String(500), nullable=False)
    module_boundaries = db.Column(db.Text, nullable=False)
    active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.String(40), nullable=False)


class Finding(db.Model):
    __tablename__ = "findings"
    id = db.Column(db.Integer, primary_key=True)
    target_id = db.Column(db.Integer, db.ForeignKey("targets.id"), nullable=False)
    title = db.Column(db.String(300), nullable=False)
    affected_component = db.Column(db.String(300), nullable=False)
    category = db.Column(db.String(100), nullable=False)
    severity = db.Column(db.String(20), nullable=False)
    status = db.Column(db.String(30), nullable=False, default="Needs Review")
    evidence = db.Column(db.Text, nullable=False)
    ai_interpretation = db.Column(db.Text)
    reproduction_notes = db.Column(db.Text)
    remediation = db.Column(db.Text)
    justification = db.Column(db.Text)
    source = db.Column(db.String(30), nullable=False)
    created_at = db.Column(db.String(40), nullable=False)
    updated_at = db.Column(db.String(40), nullable=False)
    target = db.relationship("Target")


class AssessmentSession(db.Model):
    __tablename__ = "assessment_sessions"
    id = db.Column(db.Integer, primary_key=True)
    target_id = db.Column(db.Integer, db.ForeignKey("targets.id"), nullable=False)
    name = db.Column(db.String(200), nullable=False)
    methodology = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(30), nullable=False, default="In Progress")
    created_at = db.Column(db.String(40), nullable=False)
    target = db.relationship("Target")


with app.app_context():
    db.create_all()


@app.before_request
def require_access_password():
    password = os.getenv("APP_PASSWORD")
    if not password:
        return None
    if request.endpoint == "login" or request.endpoint == "static":
        return None
    if not session.get("authenticated"):
        return redirect("/login")


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        if request.form.get("password") == os.getenv("APP_PASSWORD"):
            session["authenticated"] = True
            return redirect("/")
        error = "Invalid access password."
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


SENSITIVE_PATTERNS = (
    (r"(?i)\b(?:password|passwd|secret|token|cookie|authorization)\b\s*[:=]\s*[^\s,;]+", "[REDACTED_CREDENTIAL]"),
    (r"(?i)\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "[REDACTED_EMAIL]"),
    (r"(?i)(?:\b09\d{9}\b|\b\+63\d{9,10}\b)", "[REDACTED_PHONE]"),
)


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def redact(text):
    value = text or ""
    for pattern, replacement in SENSITIVE_PATTERNS:
        value = re.sub(pattern, replacement, value)
    return value


def parse_host(url):
    parsed = urlparse((url or "").strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("URL must be a valid HTTP or HTTPS address.")
    return parsed.hostname


def safe_private_host(host):
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(host))
        return ip.is_private or ip.is_loopback
    except (OSError, ValueError):
        return False


def derive_advisory(title, evidence="", category="", component=""):
    combined = f"{title} {evidence}".lower()
    if "header" in combined:
        result = ("The response lacks or misconfigures a browser security header. This may increase exposure to client-side attacks, depending on the affected route.",
                  "Enable the relevant HTTP security headers and validate them on the affected CoolMaster route.", "Medium")
    elif "access" in combined or "authorization" in combined:
        result = ("The evidence suggests a possible authorization boundary issue. Manual role-based testing is required.",
                  "Enforce server-side role and ownership checks for owner, manager, technician, and customer operations.", "High")
    elif "injection" in combined or "input" in combined:
        result = ("The finding may indicate unsafe handling of booking, customer, or inventory input.",
                  "Use parameterized queries, strict allowlists, server-side validation, and context-safe output encoding.", "High")
    elif "cookie" in combined or "session" in combined:
        result = ("Session or cookie behavior may expose authenticated state after login or logout.",
                  "Use Secure, HttpOnly, and SameSite cookie attributes and invalidate sessions on logout.", "High")
    else:
        result = (f"The observed evidence may indicate a security weakness in {component or 'the affected component'}, but it requires manual verification.",
                  f"Review the affected workflow, collect reproducible evidence, and apply the appropriate secure control for {category or 'this issue'}.", "Medium")
    return {"interpretation": redact(result[0]), "remediation": redact(result[1]), "severity": result[2]}


def ai_draft(title, evidence, category, component):
    key = os.getenv("OPENAI_API_KEY")
    model = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
    if not key:
        return derive_advisory(title, evidence, category, component)

    prompt = (
        "You are assisting an authorized security assessor. Analyze only the sanitized evidence below. "
        "Return strict JSON with interpretation, remediation, and severity (Low/Medium/High/Critical). "
        "Do not confirm exploitability or add secrets.\n"
        f"Title: {title}\nCategory: {category}\nComponent: {component}\nEvidence: {redact(evidence)}"
    )
    try:
        response = requests.post(
            "https://api.openai.com/v1/chat/completions",
            headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
            json={"model": model, "temperature": 0.1,
                  "messages": [{"role": "system", "content": "Respond with valid JSON only."},
                               {"role": "user", "content": prompt}]},
            timeout=20,
        )
        response.raise_for_status()
        content = response.json()["choices"][0]["message"]["content"]
        result = json.loads(content)
        severity = result.get("severity", "Medium")
        if severity not in ("Low", "Medium", "High", "Critical"):
            severity = "Medium"
        return {"interpretation": redact(result.get("interpretation", "")),
                "remediation": redact(result.get("remediation", "")),
                "severity": severity}
    except (requests.RequestException, KeyError, json.JSONDecodeError):
        return derive_advisory(title, evidence, category, component)


def authorized_scan_target(target):
    if os.getenv("ALLOW_PUBLIC_SCAN", "false").lower() != "true" and not safe_private_host(target.host):
        raise ValueError("Scanning is disabled outside explicitly approved private or loopback hosts.")


@app.route("/")
def dashboard():
    targets = Target.query.order_by(Target.id.desc()).all()
    findings = Finding.query.join(Target).order_by(Finding.id.desc()).all()
    sessions = AssessmentSession.query.join(Target).order_by(AssessmentSession.id.desc()).all()
    summary = {
        "targets": len(targets),
        "findings": len(findings),
        "confirmed": sum(f.status == "Confirmed" for f in findings),
        "critical": sum(f.severity == "Critical" for f in findings),
    }
    return render_template("dashboard.html", targets=targets, findings=findings, sessions=sessions, summary=summary)


@app.route("/targets", methods=["GET", "POST"])
def targets():
    error = None
    if request.method == "POST":
        try:
            host = parse_host(request.form["url"])
            ports = sorted(set(p.strip() for p in request.form.get("permitted_ports", "").split(",") if p.strip()))
            target = Target(
                name=request.form["name"].strip(),
                url=request.form["url"].strip().rstrip("/"),
                host=host,
                permitted_ports=", ".join(ports),
                authorization_ref=request.form["authorization_ref"].strip(),
                module_boundaries=request.form["module_boundaries"].strip(),
                created_at=now(),
            )
            db.session.add(target)
            db.session.commit()
            return redirect("/")
        except (KeyError, ValueError) as exc:
            error = str(exc)
    return render_template("targets.html", targets=Target.query.order_by(Target.id.desc()).all(), error=error)


@app.route("/findings", methods=["GET", "POST"])
def findings():
    if request.method == "POST":
        evidence = redact(request.form["evidence"])
        ai = ai_draft(request.form["title"], evidence, request.form["category"], request.form["affected_component"])
        finding = Finding(
            target_id=int(request.form["target_id"]),
            title=request.form["title"].strip(),
            affected_component=request.form["affected_component"].strip(),
            category=request.form["category"].strip(),
            severity=request.form["severity"].strip(),
            evidence=evidence,
            ai_interpretation=ai["interpretation"],
            reproduction_notes=redact(request.form.get("reproduction_notes", "")),
            remediation=redact(request.form.get("remediation") or ai["remediation"]),
            justification="",
            source="Manual",
            created_at=now(),
            updated_at=now(),
        )
        db.session.add(finding)
        db.session.commit()
        return redirect(f"/findings/{finding.id}")
    return render_template("findings.html",
                           targets=Target.query.filter_by(active=True).order_by(Target.id.desc()).all(),
                           findings=Finding.query.order_by(Finding.id.desc()).all())


@app.route("/findings/<int:finding_id>", methods=["GET", "POST"])
def finding_detail(finding_id):
    finding = db.session.get(Finding, finding_id)
    if finding is None:
        return "Finding not found", 404
    if request.method == "POST":
        finding.status = request.form["status"]
        finding.severity = request.form["severity"]
        finding.justification = redact(request.form["justification"])
        finding.remediation = redact(request.form["remediation"])
        finding.updated_at = now()
        db.session.commit()
        return redirect(f"/findings/{finding_id}")
    return render_template("finding_detail.html", finding=finding)


@app.route("/ai/draft", methods=["POST"])
def ai_draft_endpoint():
    data = request.get_json(silent=True) or request.form
    result = ai_draft(data.get("title", ""), redact(data.get("evidence", "")),
                      data.get("category", ""), data.get("affected_component", ""))
    return jsonify({**result, "disclaimer": "Advisory only; a human assessor must verify this finding."})


@app.route("/imports", methods=["GET", "POST"])
def imports():
    message = None
    if request.method == "POST":
        target = db.session.get(Target, int(request.form["target_id"]))
        if target is None:
            return "Target not found", 404
        source = request.form["source"]
        raw = request.files["file"].read().decode("utf-8", errors="replace")
        created = 0
        if source == "ZAP":
            try:
                payload = json.loads(raw)
                alerts = payload if isinstance(payload, list) else payload.get("site", [{}])[0].get("alerts", [])
            except (json.JSONDecodeError, IndexError):
                alerts = []
            for alert in alerts:
                title = alert.get("name") or alert.get("alert") or "ZAP Finding"
                evidence = redact(json.dumps(alert, ensure_ascii=False)[:4000])
                ai = ai_draft(title, evidence, "Application Security", alert.get("uri", "CoolMaster web workflow"))
                db.session.add(Finding(target_id=target.id, title=title,
                    affected_component=alert.get("uri", "Unknown URL"),
                    category="Application Security",
                    severity=alert.get("risk", ai["severity"]) or ai["severity"],
                    evidence=evidence, ai_interpretation=ai["interpretation"],
                    remediation=ai["remediation"], source="ZAP",
                    created_at=now(), updated_at=now()))
                created += 1
        else:
            for line in raw.splitlines():
                if "/tcp" not in line or " open " not in f" {line.lower()} ":
                    continue
                ai = ai_draft(f"Exposed service: {line}", line, "Security Configuration", "Authorized host")
                db.session.add(Finding(target_id=target.id, title=f"Exposed service: {line.strip()}",
                    affected_component="Host service", category="Security Configuration",
                    severity=ai["severity"], status="Needs Review", evidence=redact(line),
                    ai_interpretation=ai["interpretation"],
                    reproduction_notes="Verify whether this port and service are explicitly in the approved scope.",
                    remediation=ai["remediation"], source="Nmap",
                    created_at=now(), updated_at=now()))
                created += 1
        db.session.commit()
        message = f"Imported {created} candidate finding(s)."
    return render_template("imports.html", message=message,
                           targets=Target.query.filter_by(active=True).order_by(Target.id.desc()).all())


@app.route("/sessions", methods=["POST"])
def sessions():
    db.session.add(AssessmentSession(
        target_id=int(request.form["target_id"]),
        name=request.form["name"].strip(),
        methodology=request.form["methodology"].strip(),
        status="In Progress",
        created_at=now(),
    ))
    db.session.commit()
    return redirect("/")


@app.route("/scans/nmap", methods=["POST"])
def run_nmap():
    if os.getenv("ENABLE_TOOL_EXECUTION", "false").lower() != "true":
        return jsonify({"error": "Tool execution is disabled. Use the import page or enable it on an isolated assessor host."}), 403
    target = db.session.get(Target, int(request.form["target_id"]))
    if target is None:
        return jsonify({"error": "Target not found"}), 404
    try:
        authorized_scan_target(target)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 403

    ports = [p.strip() for p in target.permitted_ports.split(",") if p.strip()]
    if not ports:
        return jsonify({"error": "Register at least one permitted port before scanning."}), 400
    command = ["nmap", "-Pn", "-sT", "-T3", "-p", ",".join(ports), "-oN", "-", target.host]
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=300, check=False)
    except FileNotFoundError:
        return jsonify({"error": "Nmap is not installed on this assessor host."}), 503
    except subprocess.TimeoutExpired:
        return jsonify({"error": "Nmap scan exceeded the 5-minute limit."}), 504
    if completed.returncode != 0:
        return jsonify({"error": "Nmap failed.", "details": redact(completed.stderr)}), 502

    created = 0
    for line in completed.stdout.splitlines():
        if "/tcp" in line and " open " in f" {line.lower()} ":
            ai = ai_draft(f"Exposed service: {line}", line, "Security Configuration", "Authorized host")
            db.session.add(Finding(target_id=target.id, title=f"Exposed service: {line.strip()}",
                affected_component="Host service", category="Security Configuration",
                severity=ai["severity"], evidence=redact(line),
                ai_interpretation=ai["interpretation"], remediation=ai["remediation"],
                reproduction_notes="Controlled Nmap result; verify within the approved host and ports.",
                source="Nmap", created_at=now(), updated_at=now()))
            created += 1
    db.session.commit()
    return jsonify({"status": "completed", "findings_created": created})


@app.route("/report")
def report():
    target_id = request.args.get("target_id", type=int)
    target = db.session.get(Target, target_id) if target_id else None
    query = Finding.query
    session_query = AssessmentSession.query
    if target:
        query = query.filter_by(target_id=target.id)
        session_query = session_query.filter_by(target_id=target.id)
    findings = query.order_by(Finding.id.desc()).all()
    sessions = session_query.order_by(AssessmentSession.id.desc()).all()
    return render_template("report.html", target=target, findings=findings, sessions=sessions)


@app.route("/documentation")
def documentation():
    return render_template("documentation.html")


@app.route("/report.csv")
def report_csv():
    target_id = request.args.get("target_id", type=int)
    query = Finding.query
    if target_id:
        query = query.filter_by(target_id=target_id)
    import csv
    import io
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID", "Title", "Target", "Component", "Category", "Severity", "Status", "Source", "Evidence", "Remediation"])
    for finding in query.order_by(Finding.id.desc()).all():
        writer.writerow([
            finding.id, finding.title, finding.target.name, finding.affected_component,
            finding.category, finding.severity, finding.status, finding.source,
            finding.evidence, finding.remediation or "",
        ])
    from flask import Response
    return Response(output.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=coolmaster-assessment.csv"})


@app.route("/api/status")
def api_status():
    return jsonify({"status": "ok", "database": "connected",
                    "targets": Target.query.count(), "findings": Finding.query.count(),
                    "tool_execution": os.getenv("ENABLE_TOOL_EXECUTION", "false").lower() == "true"})


@app.errorhandler(413)
def request_too_large(error):
    return jsonify({"error": "Upload exceeds the 10 MB limit."}), 413


if __name__ == "__main__":
    app.run(debug=os.getenv("FLASK_DEBUG", "false").lower() == "true",
            host="0.0.0.0", port=int(os.getenv("PORT", "5000")))
