# VulnTrack

A vulnerability tracker that takes in security findings from internal and external reports and tracks them through triage, assignment and remediation.

## Setup

Requires Docker.

```bash
git clone https://github.com/RuneKrogh/vulntrack.git
cd vulntrack
cp .env.example .env   # then set your own passwords, client secret and encryption key
docker compose up --build
```

Open <http://localhost:8000>. Use `localhost` and not `127.0.0.1`, since the login redirects expect it. The Keycloak admin console shares the local login host at <http://localhost:8080/admin/>. Set a unique admin password in `.env` before the first start. To start over with an empty database, run `docker compose down -v` before starting it again.

This Compose setup is for local testing. The app and Keycloak bind to loopback. PostgreSQL has no published port. In production, restrict administration to a separate private address, block admin routes on the public login host and replace the demo accounts. The API needs directory lookup access to Keycloak internally.

Dependencies are installed and built inside containers, so nothing from npm or NuGet runs on your machine.

The descriptions and reporter emails of findings are encrypted with `ENCRYPTION_KEY`. It must be 32 random bytes in base64, which `openssl rand -base64 32` gives you. The app doesn't start without a valid key, and findings can't be read without the key they were saved with.

Keep the key in the local .env file and back it up separately from PostgreSQL. Compose mounts it as a secret for the API. Keep the same key across restarts. Replacing it does not rotate existing keys. Losing it makes the protected fields unreadable.

Before upgrading, stop the old app and back up the database. On startup the API encrypts existing descriptions and emails in one transaction. If the conversion fails, keep the same key and restart after correcting the error. To roll back, restore the pre-upgrade backup. Protect old backups and database logs. The upgrade does not securely erase old storage.

Each finding has a random data key protected by the master key. AES-256-GCM binds the protected fields to the finding ID and field name. Titles and asset names remain searchable, so keep sensitive details in the description.

## Test users

| Username | Password | Role | Can |
|---|---|---|---|
| analyst | analyst-test-pw | Analyst | See all findings, create, edit, assign and triage them, manage progress and accept risk |
| developer | developer-test-pw | Developer | See only the findings assigned to them, set them to In progress or Remediated, and edit them except for the severity |
| pm | pm-test-password | PM | The same as an analyst |
| auditor | auditor-test-pw | Auditor | See all findings and the dashboard, but not change anything |

An analyst or PM must move a New finding to Triaged. Assigning a developer does not change the status. The assigned developer, an analyst or a PM can then move it to In progress and finally Remediated. An analyst or PM can also accept the risk from Triaged or In progress. Remediated and Accepted risk are closed.

Only analysts and PMs see the reporter's email on findings from the public form.

## Reporting a vulnerability

External reporters use the form at <http://localhost:8000/report>, which needs no login. Each IP address can send 5 reports per 10 minutes, so the form can't be used to flood the database. Restarting the app with `docker compose restart app` resets the limit.

## Supply chain checks

CI builds the container image, creates a CycloneDX SBOM of it with Syft and scans that SBOM with Grype. The build fails on High or Critical vulnerabilities. The SBOM is saved as a workflow artifact. Main is rescanned every Monday, so newly published vulnerabilities show up without a code change.

## Tests

The tests need the .NET 10 SDK and a running Docker, since they start a PostgreSQL container.

```bash
dotnet test --solution backend/VulnTrack.slnx
```
