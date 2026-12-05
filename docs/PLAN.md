# Deckard plan

## Flow
text file upload (.txt, .eml) -> parser -> ParsedEmail -> engine (6 analyzers) -> RiskScorer -> DetectionReport -> JSON / web UI

## Layout
    deckard/
      models.py      # all dataclasses and enums
      parser.py      # file bytes -> ParsedEmail
      engine.py      # runs analyzers, handles errors, builds report
      scoring.py     # ScoringPolicy + RiskScorer
      analyzers/     # sender, authentication, header, content, url, attachment
      data/*.json    # brands, content patterns, malicious urls, shorteners, extensions
      web.py         # FastAPI + Jinja
      history.py     # save / list scan summaries (SQLite locally, RDS PostgreSQL on AWS)
    terraform/       # (repo root) all AWS infrastructure
    tests/

No separate orchestrator and no analyzer class hierarchy: each analyzer module exposes
its list of rules; engine.py runs them.

## Models
ParsedEmail = sender, authentication, headers, content, urls, attachments
- ParsedSender: display_name, address, domain, reply_to_addresses
- ParsedAuthentication: spf_results, dkim_results, dmarc_results (list or None)
- ParsedHeaders: raw_headers [(name, value)] in order with duplicates, message_id,
  message_date, received_headers, received_at, mime_version, content_type, parsing_defects
- ParsedContent: subject, body_text, body_html_text (do not count the same text twice)
- ParsedURL: raw_url, display_text, hostname, registered_domain
- ParsedAttachment: filename, extension, content_type, content_disposition (no bytes)

None = absent, "" = present and empty, [] = checked and found nothing.
Extraction failure must be marked explicitly (propose the simplest way in stage 1),
and affected rules return UNDETERMINED.
If From holds several mailboxes or none can be parsed, choose simple handling and record it.

Output:
- Evidence: field, value, description
- RuleEvaluation: rule_id, rule_name, status, severity, description, evidence=[], reason=None
- AnalyzerResult: analyzer_name, status, execution_time_ms, rule_evaluations, error_message
- RiskAssessment: score (int), risk_level, verdict, decision_method,
  triggering_rule_ids, data_sufficiency, explanation
- ScanMetadata: scan_id, timestamp (UTC), engine_version, ruleset_version,
  scoring_version, execution_time_ms
- EmailSummary: message_id, sender, subject
- AnalysisSummary: status, total_rules, matched / not_matched / not_applicable /
  undetermined / error counts
- DetectionReport: metadata, email_summary, analysis_summary, risk_assessment, analyzer_results

Enums (str values are the lowercase names):
- RuleStatus: MATCHED, NOT_MATCHED, NOT_APPLICABLE, UNDETERMINED, ERROR
- Severity: LOW, MEDIUM, HIGH, CRITICAL (fixed per rule; propose one per rule for approval)
- AnalyzerName: SENDER, AUTHENTICATION, HEADER, CONTENT, URL, ATTACHMENT
- AnalyzerStatus / AnalysisStatus: COMPLETED, PARTIAL, FAILED
- RiskLevel: LOW, MEDIUM, HIGH, CRITICAL
- Verdict: LIKELY_LEGITIMATE, SUSPICIOUS, PHISHING
- DecisionMethod: WEIGHTED_SCORING, CRITICAL_OVERRIDE
- DataSufficiency: SUFFICIENT, LIMITED, INSUFFICIENT

Statuses: MATCHED/NOT_MATCHED/NOT_APPLICABLE are valid. All valid = COMPLETED,
some = PARTIAL, none = FAILED. A rule that raises becomes ERROR and the rest still run.
All 48 rules always appear in the report.

## Input
The assignment requires a text file with email content. Accept .txt and .eml.
- With email headers: parse as a message.
- Plain text without headers: treat all of it as the body. Sender, header and
  authentication data are unavailable, so those rules are UNDETERMINED, not MATCHED.

## Stages
0. Read the assignment. Map every requirement to a stage, list conflicts, give a time
   budget up to the deadline. No code.
1. Skeleton end to end: models, parser (.txt and .eml), engine, scorer, URL analyzer,
   CLI that prints the verdict and the detected indicators, tests.
2. Sender and Attachment analyzers.
3. Authentication, Header and Content analyzers; scenarios: benign, suspicious,
   phishing, plain text, malformed.
4. Simple web UI + JSON API: upload, results, history of scans, GET /health.
5. AWS with Terraform (required): two EC2 instances in two availability zones, ALB with
   health checks, RDS for history, security groups (RDS reachable only from EC2, EC2 only
   from ALB), least-privilege IAM, no secrets in Git. Prefer managed AWS features.
   Check what the account's free plan allows and estimate cost before any apply.
6. Monitoring (required), each one demonstrable: EC2 health, CPU and system resources,
   ALB request count, successful vs failed requests, where application logs are viewed
   (CloudWatch). Add a failover test, a short troubleshooting guide and screenshots.
7. Documentation and delivery: README, architecture and decisions, run / deploy /
   destroy steps, private GitHub repository, interview practice (availability,
   permissions, security, reliability).
8. Bonuses only if all above is done: ElastiCache, performance notes, Gmail add-on.

Demo: infrastructure is deployed with Terraform live. RDS may be created in advance, so
keep it separable from the rest. After testing, run terraform destroy and verify removal.
Budget is $100 on an AWS free plan; do not upgrade or add a card.

If time runs short, cut bonuses, then UI polish, then rules (a rule not implemented
returns UNDETERMINED with reason "not implemented" and is listed in the README).
AWS, monitoring and README are required and are not cut.
