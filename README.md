# Phishing Email Analyzer

Flask web app for SOC / security-awareness workflows. Analysts sign in with a **Windows Server 2025 Active Directory** account over LDAP/LDAPS, paste a raw email (or upload `.eml`), and get:

- SPF, DKIM, and DMARC results from `Authentication-Results` / `Received-SPF`
- Extracted URLs (shorteners, IP hosts, punycode, brand look-alikes, link-text mismatch)
- Attachment metadata (name, type, size, SHA-256, dangerous or double extensions)
- A phishing risk score from **0–100** plus the indicators that produced it
- Scan history in **SQLite**
- A plain-English write-up from **Claude** (or a local rule-based fallback if no API key is set)

This is a **defensive** inspection tool. It does not send mail, crawl live phishing sites, or generate exploit payloads.

## Quick start

```powershell
cd C:\Users\m68al\phishing-email-analyzer
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
```

Edit `.env`. Until a domain controller is reachable, use a local account:

```
AUTH_MODE=dev
DEV_USERNAME=analyst
DEV_PASSWORD=changeme
SECRET_KEY=replace-with-a-long-random-value
```

Run:

```powershell
python app.py
```

Open http://127.0.0.1:5000 and sign in. Paste `sample_emails/phishing_paypal.eml` or `sample_emails/legitimate_github.eml`.

## Windows Server 2025 Active Directory (LDAP)

Windows Server 2025 domain controllers commonly require **LDAP signing** and **channel binding**. Use **LDAPS on port 636** rather than plaintext LDAP.

1. On the DC, confirm LDAPS is listening (an AD CS or other certificate must be present on the Domain Controller).
2. Open TCP **636** from the Flask host to the DC.
3. Export the enterprise CA certificate if the Flask host does not already trust it, and point `LDAP_CA_CERT_FILE` at the PEM file.
4. Optionally create a security group (for example `CN=Phishing Analysts,OU=Security,DC=corp,DC=example,DC=com`) and set `LDAP_REQUIRED_GROUP` so only members can sign in. Nested membership is checked with the AD `LDAP_MATCHING_RULE_IN_CHAIN` rule.

`.env` for a domain `corp.example.com`:

```
AUTH_MODE=ldap
LDAP_HOST=dc01.corp.example.com
LDAP_PORT=636
LDAP_USE_SSL=true
LDAP_VALIDATE_CERT=true
LDAP_CA_CERT_FILE=C:\certs\corp-ca.pem
LDAP_BASE_DN=DC=corp,DC=example,DC=com
LDAP_UPN_SUFFIX=corp.example.com
LDAP_DOMAIN=CORP
LDAP_REQUIRED_GROUP=CN=Phishing Analysts,OU=Security,DC=corp,DC=example,DC=com
```

Users may sign in as `jsmith`, `jsmith@corp.example.com`, or `CORP\jsmith`. The app binds as that user (no shared service-account password). NTLM bind is tried if UPN/SIMPLE bind is rejected.

Lab-only: set `LDAP_VALIDATE_CERT=false` if you must skip certificate checks. Do not do that in production.

STARTTLS on port 389 is supported with `LDAP_USE_SSL=false`, `LDAP_START_TLS=true`, and `LDAP_PORT=389`.

If sign-in fails with a channel-binding or LDAP-signing error, prefer LDAPS (636) and a CA-trusted certificate. Windows Server 2025 DCs often reject unsigned LDAP on 389.

## Claude explanations

Set `ANTHROPIC_API_KEY` in `.env`. Optional: `CLAUDE_MODEL` (default `claude-sonnet-4-20250514`).

The model receives structured scan findings (not a request to attack anyone) and returns a short analyst-style summary. If the key is missing or the API call fails, the app stores a local explanation instead.

## Risk score (0–100)

Weighted indicators are summed and capped at 100:

| Area | Examples | Typical weight |
| --- | --- | --- |
| SPF / DKIM / DMARC | fail, softfail, missing | 10–25 each |
| Identity | From vs Reply-To / Return-Path, brand impersonation | 10–18 |
| URLs | `@` decoy host, IP URL, punycode, shortener, link mismatch | 6–22 |
| Attachments | `.exe`, macros, double extension | 8–28 |
| Content | urgency wording, credential requests, HTML forms | 8–16 |

**Low** 0–24 · **Medium** 25–49 · **High** 50–74 · **Critical** 75–100.

Passing SPF+DKIM+DMARC trims 8 points so a clean authenticated message is not over-scored for mild wording.

## Project layout

```
app.py              Flask app and routes
auth_ldap.py        AD LDAP / LDAPS / optional nested group gate
email_analyzer.py   Header, URL, attachment, and scoring logic
claude_explain.py   Anthropic API + rule-based fallback
models.py           SQLite Scan model
config.py           Environment configuration
templates/          Bootstrap 5 UI
static/css/app.css
sample_emails/      Demo .eml files
instance/scans.db   Created at runtime
```

History is per signed-in username. Raw source is stored (truncated above ~400 KB) so an analyst can reopen a scan.

## Security notes

- Bind the app to `127.0.0.1` unless it sits on a trusted analyst VLAN.
- Use HTTPS in front of Flask if it is exposed beyond localhost.
- Change `SECRET_KEY`. Do not log passwords; LDAP bind uses the posted password only in memory.
- Treat uploaded mail as sensitive. SQLite lives in `instance/`.
