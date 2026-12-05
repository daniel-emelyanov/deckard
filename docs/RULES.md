# Rules, weights and scoring

Static, deterministic checks. A finding is a signal, not proof.
Format: ID (weight) name: condition. [note]

## Sender (25)
- SND-001 (4) Brand Impersonation: known brand identified and domain not approved for it
- SND-002 (2) Display Name Mismatch: displayed identity does not fit the address, per brand data [overlaps 001]
- SND-003 (3) Embedded Email Address: display name holds an address different from the real one
- SND-004 (3) Character Substitution: substitutions create similarity to a brand (M1CR0S0FT)
- SND-005 (1) Character Spacing: removing odd spacing reveals a brand (P A Y P A L)
- SND-006 (1) Reply-To Mismatch: Reply-To differs from sender [common in support systems]
- SND-007 (4) Domain Typosquatting: domain within small edit distance of a brand domain
- SND-008 (3) Unicode Homoglyphs: confusable characters imitate a brand [non-Latin names are fine]
- SND-009 (3) Deceptive Subdomain: brand in a subdomain of an unrelated registered domain
- SND-010 (1) Invisible Characters: suspicious zero-width/control characters

## URL (23)
- URL-001 (9) Malicious URL: match in local malicious list [critical override]
- URL-002 (4) Link Text Mismatch: displayed address differs from destination ["click here" is not an address]
- URL-003 (5) Lookalike Domain: domain similar to a brand domain
- URL-004 (1) Excessive Domains: unusually many unique registered domains
- URL-005 (2) Bare IP Address: host is an IP
- URL-006 (1) Punycode: a host label starts with xn--
- URL-007 (1) URL Shortener: registered domain in shortener list

## Authentication (20)
Interpret existing results only, no own verification. Use only results from a trusted source.
Sender-injected headers do not create trust. Distinguish none, fail, softfail, neutral,
temperror, permerror.
- AUTH-001 (4) SPF Failure
- AUTH-002 (4) DKIM Failure
- AUTH-003 (8) DMARC Failure
- AUTH-004 (1) SPF Missing: trusted source processed and SPF absent or "none"
- AUTH-005 (1) DKIM Missing: same
- AUTH-006 (2) DMARC Missing: same
OPEN DECISION (decide in stage 3 and record it): which source is trusted for an uploaded EML, and how
to resolve multiple or conflicting results. If provenance cannot be established: UNDETERMINED.

## Attachment (17), metadata only
- ATT-001 (4) Dangerous File Extension
- ATT-002 (5) Double Extension: harmless extension before a dangerous one [tar.gz is fine]
- ATT-003 (2) MIME Type Mismatch: extension contradicts declared content type
- ATT-004 (1) Suspicious Archive: archive or disk image extension
- ATT-005 (2) Macro-Enabled Document
- ATT-006 (3) Filename Obfuscation: odd spacing or direction/disguise characters

## Header (9)
- HDR-001 (1) Missing Required Headers: From or Date [Subject not required]
- HDR-002 (2) Duplicate Headers: single-instance header repeats [Received may repeat]
- HDR-003 (1) Malformed Headers: invalid syntax [allow legacy syntax]
- HDR-004 (0) Missing Message-ID
- HDR-005 (1) Invalid Message-ID: present but bad syntax
- HDR-006 (1) Timestamp Anomaly: significant time contradiction, e.g. future date
- HDR-007 (1) Received Chain Anomaly: structural or chronological anomaly
- HDR-008 (2) MIME Structure Anomaly: e.g. multipart without boundary, including nested parts

## Content (6), subject and body, patterns in data file
- CNT-001 (0) Urgency
- CNT-002 (1) Fear & Threats
- CNT-003 (2) Credential Request
- CNT-004 (1) Financial Request
- CNT-005 (0) Reward & Enticement
- CNT-006 (0) Secrecy
- CNT-007 (0) Authority
- CNT-008 (0) Excessive Capitalization
- CNT-009 (0) Excessive Punctuation
- CNT-010 (1) Obfuscated Keywords: normalization reveals a hidden keyword
- CNT-011 (1) Sensitive Information Request

## Values not yet decided
Edit-distance threshold, URL-004 count, capitalization and punctuation ratios, timestamp
tolerance, content phrases (propose English only), brand list, extension lists.
Propose a simple value for each when you reach it, record it in docs/DECISIONS.md, keep it in data/config.
Use a public suffix list for registered domains, never "last two labels".

## Scoring
- Score = sum of weights of unique MATCHED rule IDs. No normalization, caps or bonuses.
- 0-9 LOW / LIKELY_LEGITIMATE; 10-24 MEDIUM / SUSPICIOUS; 25-44 HIGH / PHISHING;
  45-100 CRITICAL / PHISHING.
- URL-001 MATCHED: CRITICAL, PHISHING, CRITICAL_OVERRIDE; the score is kept.
- triggering_rule_ids: sorted override IDs, otherwise matched IDs with weight > 0.
- Data sufficiency never changes the decision: INSUFFICIENT = no rule MATCHED/NOT_MATCHED;
  LIMITED = some completed and some ERROR/UNDETERMINED; else SUFFICIENT.
  The UI must show a clear warning when not SUFFICIENT.
- Policy validation at start: 48 unique IDs, non-negative integer weights, analyzer sums
  25/23/20/17/9/6 = 100, ascending thresholds from 0, override IDs exist.
- Tests: boundaries 9/10, 24/25, 44/45; duplicates counted once; URL-001 alone = 9, CRITICAL;
  empty input = 0, LOW, INSUFFICIENT.

Weights and thresholds are an initial heuristic calibration, not probabilities.
