# Deckard Phishing Detection Tool

<p align="center">
  <img src="deckard.svg" alt="Deckard banner" width="100%" />
</p>

Deckard is a rule-based phishing email detector. Scan an email from the command line, upload it
through the web interface, or scan an open message from the Gmail add-on. Each report shows a
verdict, a risk score, the indicators that triggered it, and how much of the message could be checked.

## Why Deckard?

I named the project after Rick Deckard, the protagonist of Philip K. Dick’s *Do Androids Dream of
Electric Sheep?* In the novel, Deckard looks for clues that reveal androids passing as human. I saw
a parallel in phishing detection. A message can look like it came from someone you trust, and a
small detail, such as a reply address on a different domain, can give it away. Deckard checks for
those details and shows the evidence behind its verdict.

## Quick start

Use Python 3.14 and run these commands from the repository root.

**Windows PowerShell**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

**Linux and macOS**

```bash
python3.14 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

### Scan a sample

```bash
python -m deckard tests/samples/phishing.eml
python -m deckard tests/samples/phishing.eml --json
```

The bundled synthetic sample produces the following summary, followed by the matched indicators and
their evidence.

```text
Verdict:    PHISHING
Risk level: CRITICAL  (score 46/100, weighted_scoring)
Sender:     service@paypa1.com
Subject:    URGENT: Your account has been suspended
Data:       sufficient
```

### Run the web app

```bash
python -m uvicorn deckard.web:app --port 8000
```

Open [http://localhost:8000](http://localhost:8000) and upload an `.eml` or `.txt` file.
The web app accepts files up to 1 MiB and uses SQLite locally. Set `DECKARD_DB_PATH` to choose
where to store its history database.

### Scan from Gmail

Open a message and select **Scan with Deckard**. The add-on sends the selected message after the
click and displays the verdict, score, and up to three findings. **See Full Analysis** opens that
scan’s saved report after owner sign-in. If the add-on sends only a subset of message fields, the card
and report show that the scan had limited coverage. Setup requires an HTTPS Deckard instance and
separate owner and add-on keys. [Gmail add-on setup](gmail-addon/README.md)

## How detection works

The parser extracts the available message fields. Six analyzers evaluate 49 rules, and the scoring
policy turns the matched rules into a risk assessment. Both the CLI and web app use the same engine.

| Analyzer | Rules | What it checks |
| --- | ---: | --- |
| Sender | 10 | Brand impersonation, display-name and Reply-To mismatches, and deceptive domains |
| Authentication | 6 | SPF, DKIM, and DMARC results recorded in a recognized authentication header |
| Header | 8 | Header structure, duplicates, and timestamp or Received-chain anomalies |
| Content | 11 | Urgency, threats, credential requests, and other suspicious wording |
| URL | 8 | Link-text mismatches, lookalike domains, IP literals, shorteners, a local URL list, and brand messages that point to a personal webmail address |
| Attachment | 6 | Filename and MIME metadata, including double extensions and macro-capable types |

Each matched rule contributes its configured weight once. A match on the local known-malicious URL
rule (`URL-001`) sets the risk level to Critical and the verdict to Phishing while preserving the
numeric score. The score reflects rule matches and should be read alongside the evidence and data
sufficiency.

| Score | Risk level | Verdict |
| --- | --- | --- |
| 0–7 | Low | Likely legitimate |
| 8–11 | Medium | Suspicious |
| 12–29 | High | Phishing |
| 30–100 | Critical | Phishing |

[Full rule list and weights](docs/RULES.md) · [Design decisions](docs/DECISIONS.md)

## Input, storage, and limitations

- **Static analysis.** Deckard parses messages in memory, evaluates URLs as text, and reads attachment
  metadata. Detection makes no external lookups and does not follow links or decode attachment
  payloads.
- **Coverage depends on the input.** An `.eml` can include headers and MIME metadata. A body-only
  `.txt` leaves sender, header, and authentication checks without the information they need. The
  report shows data sufficiency separately from the score.
- **Authentication results come from the submitted message.** Deckard reads recognized
  `Authentication-Results` headers without independently verifying SPF, DKIM, or DMARC. A forged
  header in an uploaded file can be mistaken for a genuine one.
- **Bundled detection data is limited.** The URL list contains synthetic entries, the brand list is
  illustrative, and content patterns are written for English.
- **Web history stores scan summaries.** Owner scans also store rule results and short evidence
  snippets so the owner can reopen a report. Raw messages and attachment payloads are not stored.
  Anonymous scans and owner scans have separate histories.

## JSON API

| Endpoint | Purpose |
| --- | --- |
| `POST /api/scan` | Scan a multipart upload in the `file` field and return the report and sender history |
| `GET /api/history?limit=50` | Return recent summaries for the current owner or anonymous history |
| `GET /health` | Check application liveness |
| `POST /api/gmail/scan` | Scan original MIME or reduced Gmail fields using the add-on bearer key |

## AWS deployment

The Terraform deployment serves Deckard over HTTPS through CloudFront and an Application Load
Balancer. Two EC2 instances in separate Availability Zones run the Docker image from ECR. RDS
PostgreSQL stores scan history, and ElastiCache Valkey caches detection results. CloudWatch collects
structured application logs and infrastructure metrics, and its alarms notify through SNS.

```mermaid
flowchart TD
    CF["CloudFront"] --> ALB["Application Load Balancer"]
    ALB --> A["Deckard on EC2 · AZ 1"]
    ALB --> B["Deckard on EC2 · AZ 2"]
    A --> DB["RDS PostgreSQL"]
    B --> DB
    A --> CACHE["ElastiCache Valkey"]
    B --> CACHE
```

**Deployment checks on 7 December 2026.** Both load-balancer targets were healthy, CloudFront
served HTTPS, a synthetic web scan persisted to RDS and produced CloudWatch events, and the SNS
email subscription was confirmed. A live Gmail scan used the original message and opened the
corresponding saved report after owner sign-in.

**Pending AWS checks.** Single-instance failover, owner access across both targets during failover,
cache hits and fallback, and performance measurements.

[Cloud architecture](docs/CLOUD_ARCHITECTURE_SPECIFICATION_FIXED.md) ·
[Deployment runbook](docs/DEPLOYMENT.md)

## Tests

With the virtual environment active, run the Python suite and the Gmail add-on tests. The add-on
tests use Node.js 18 or later, and the end-to-end tests start a local Deckard server.

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
node --test gmail-addon/tests/addon.test.mjs gmail-addon/tests/e2e.test.mjs
```

The [sample emails](tests/samples/) are synthetic and cover benign, suspicious, phishing, plain-text,
malformed, and empty input.
