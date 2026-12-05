# Stage 0: requirements map, conflicts, time budget

Written 2026-12-05 evening. Deadline: Monday 2026-12-07 10:00 (Asia/Jerusalem).

## Requirement -> stage

| Assignment requirement | Where | Stage |
|---|---|---|
| Script accepts a text file with email content | `deckard/parser.py`, CLI `python -m deckard scan FILE` (.txt / .eml) | 1 |
| Suspicious links (uncommon domains, IPs) | `analyzers/url.py` URL-001..007 | 1 |
| Spoofed sender addresses that look similar | `analyzers/sender.py` SND-001..010 | 2 |
| Suspicious wording | `analyzers/content.py` CNT-001..011 | 3 |
| Risk scoring | `scoring.py` (weights, thresholds, override) | 1 |
| Attachment analysis | `analyzers/attachment.py` ATT-001..006 (metadata only) | 2 |
| History of actions | `history.py` scan history (SQLite locally), shown in UI and `/api/history` | 4 |
| Print summary: likely phishing? + detected indicators | CLI output | 1 |
| Simple UI to upload and show results | `web.py` + templates | 4 |
| Bonus: Gmail add-on | not planned unless all else is done | 8 |
| AWS: Terraform, 2 EC2 in 2 AZs, ALB, RDS, security, IAM | `terraform/` | 5 (not started: needs approval) |
| Monitoring: health, CPU, ALB requests, success/failure, logs | CloudWatch | 6 (not started) |
| Bonus: ElastiCache, performance | | 8 |
| Submit private GitHub repo, docs, screenshots | README, docs | 7 (local part only) |

Extra (from PLAN.md / RULES.md): authentication results (AUTH-*), header anomalies (HDR-*),
48 rules always reported, data sufficiency warning, GET /health for the ALB.

## Conflicts and gaps found in the plan

1. **Severity approval vs autonomy.** PLAN.md says "propose one severity per rule for approval";
   I proposed severities (see `docs/DECISIONS.md`) and used them.
   They do not affect the score. Review them.
2. **URL-001 vs "never invent threat data".** The malicious list can only hold clearly synthetic
   entries on reserved TLDs (`.test`, `.invalid`). On real email URL-001 will practically never fire
   until a real feed is plugged in. Documented in README.
3. **Analyzer FAILED for plain text.** By the PLAN.md status rule, an analyzer whose rules are all
   UNDETERMINED (e.g. Sender on a plain-text file) is FAILED. That is the defined meaning
   ("no valid result"), not a crash. Kept as specified; the UI explains it.
4. **"Empty input = INSUFFICIENT"** only holds if content rules on empty text are not NOT_MATCHED.
   Decision: no subject and no body -> content rules NOT_APPLICABLE.
5. **"History Of Actions"** is ambiguous in the assignment. Interpreted as a history of scans
   (who/what was scanned, verdict, score), stored by `history.py`.
6. **RDS PostgreSQL** is a stage 5 concern. Locally history uses SQLite (stdlib). The Postgres
   branch is not written yet, because it cannot be tested without a database; it is a stage 5 task.
7. **RULES.md "Content (6)"** heading is the weight sum, not the rule count (11 rules). Total rule
   count is 48 and weight sums are 25/23/20/17/9/6 = 100: verified, no conflict.
8. **Authentication provenance** for an uploaded file cannot be proven. Decision in DECISIONS.md.
9. **PLAN.md names a `RiskScorer`.** Implemented as a plain function `assess_risk()` plus a
   `ScoringPolicy` dataclass (implementation style: plain functions). Same responsibility.

## Time budget (about 38 hours wall clock, not all working hours)

| Block | Budget |
|---|---|
| Stages 0-4 + README + EXPLAIN_HE (this session) | ~1 working day |
| Review by you, fixes | ~2 h |
| Stage 5 Terraform + first apply (after your approval) | ~5 h |
| Stage 6 monitoring + screenshots + failover test | ~3 h |
| Stage 7 GitHub (after approval), interview practice | ~2 h |
| Buffer | rest |

RDS takes ~10-15 minutes to provision; create it in advance before the demo (separate Terraform
module/state is planned for that).
