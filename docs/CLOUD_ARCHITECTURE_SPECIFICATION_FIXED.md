# Deckard — Cloud Architecture Specification

**Status:** Approved cloud design. Docker and Gmail add-on implemented and tested locally. AWS implementation, deployment verification and live Gmail testing are pending.  
**Region:** Stockholm (`eu-north-1`)  
**Internal budget:** USD 34  
**Assignment spending ceiling:** USD 100  
**Infrastructure:** Terraform  
**Scope:** AWS deployment of the Deckard rule-based phishing detection web application, integration with the existing Gmail add-on for the demo, and the approved ElastiCache performance bonus.

## 1. Purpose and governing constraints

Deploy Deckard as an observable web application with two EC2 application servers, an Application Load Balancer (ALB), and a shared Amazon RDS database. Demonstrate application-tier availability, persistence, security, monitoring, and measurable caching performance. Keep the design simple (KISS); do not add services or abstractions without approval.

- Preserve the existing rule-based detection engine, its six analyzers and intended 48 rules. Verify the actual repository implementation rather than assuming its completeness.
- Preserve the existing frontend, API, Gmail add-on and scan-history behavior except for changes necessary for cloud deployment, logging, persistence and caching.
- Do not introduce ML, external URL analysis, link fetching, or attachment execution.
- Use the existing AWS Free Plan; never upgrade to a paid account or add another payment method. Verify eligibility and remaining credits before creating resources.
- Provision infrastructure using Terraform. The assignment expects Terraform deployment during the demonstration; RDS may be provisioned beforehand if necessary.
- Use synthetic email samples only in this demonstration environment. Do not upload real sensitive messages.
- Keep source, Terraform configuration, documentation and relevant screenshots in a private GitHub repository. Never commit credentials or secrets.
- No `terraform apply`, `terraform destroy`, resource provisioning, IAM changes or account-plan changes without explicit user authorization. Review the plan first.

## 2. Architecture overview

```mermaid
flowchart TD
    U[Browser] -->|HTTPS 443| CF[CloudFront]
    G[Gmail add-on] -->|HTTPS POST /api/gmail/scan| CF
    CF -->|HTTP 80 + origin header| ALB[Internet-facing ALB]
    subgraph VPC[deckard-vpc — 10.0.0.0/16]
        subgraph A[Availability Zone A]
            E1[Public A: EC2 1 / Docker / Deckard]
            P1[Private A subnet]
        end
        subgraph B[Availability Zone B]
            E2[Public B: EC2 2 / Docker / Deckard]
            P2[Private B subnet]
        end
        ALB -->|HTTP 8000| E1
        ALB -->|HTTP 8000| E2
        E1 -->|TLS 5432| DB[(RDS PostgreSQL Single-AZ)]
        E2 -->|TLS 5432| DB
        E1 -->|TLS 6379| C[(ElastiCache Valkey Serverless)]
        E2 -->|TLS 6379| C
    end
    ECR[Private ECR] --> E1
    ECR --> E2
    SM[Secrets Manager] --> E1
    SM --> E2
    E1 --> CW[CloudWatch]
    E2 --> CW
    ALB --> CW
    DB --> CW
    CF --> CW
    C --> CW
    CW --> SNS[SNS email notifications]
```

The diagram is logical: ALB nodes occupy both public subnets; RDS resides in one private subnet selected from its two-subnet DB subnet group; ElastiCache uses the existing private subnets. CloudFront is global. All regional workload resources are in Stockholm unless a service requires otherwise. The two application servers are identical and stateless with respect to persistent data. Gmail runs the add-on in Apps Script. Its card links to the stored report in the browser through the same CloudFront distribution.

## 3. Batch 1 — Networking

### 3.1 VPC and subnets

| Setting | Approved value |
|---|---|
| VPC name | `deckard-vpc` |
| IPv4 CIDR | `10.0.0.0/16` |
| Availability Zones | Two distinct available AZs in `eu-north-1` |
| Public A | `10.0.1.0/24` |
| Public B | `10.0.2.0/24` |
| Private A | `10.0.3.0/24` |
| Private B | `10.0.4.0/24` |

AZ A and AZ B are logical labels, not fixed AWS AZ names. Select two supported AZs during implementation. Place one EC2 in each public subnet and associate the ALB with both public subnets. Use both private subnets for the DB subnet group and ElastiCache configuration.

### 3.2 Routing and connectivity

- One Internet Gateway attached to the VPC.
- One public route table: VPC local route plus `0.0.0.0/0` to the Internet Gateway; associate both public subnets.
- Private route table: VPC local routing only; associate both private subnets.
- No NAT Gateway, NAT instance or VPC endpoints.
- EC2 instances receive public IPv4 addresses for outbound bootstrap, ECR, SSM and monitoring connectivity. They must not expose the application or SSH directly to the internet. ALB-to-EC2 traffic uses private IP connectivity.
- Use default Network ACLs; enforce resource-level access via security groups.
- Ensure VPC DNS resolution and hostnames are available for service connectivity; verify during implementation.

### 3.3 Security groups (final configuration after Batches 3 and 7)

| Security group | Inbound source | Protocol / port |
|---|---|---|
| ALB SG | AWS-managed CloudFront origin-facing prefix list | TCP 80 |
| EC2 SG | ALB SG | TCP 8000 |
| RDS SG | EC2 SG | TCP 5432 |
| `deckard-cache-sg` | EC2 SG | TCP 6379 |

The ALB additionally validates the CloudFront custom origin header at listener level. No public SSH, direct public application ingress, or public database/cache ingress. Outbound connectivity must support approved service access and bootstrap; do not invent extra inbound rules. Verify prefix-list quota and any service-specific port requirements before deployment.

## 4. Batch 2 — Compute

| Setting | Approved value |
|---|---|
| Instances | Two fixed EC2 instances, `deckard-ec2-1` and `deckard-ec2-2` |
| Placement | One per public subnet / AZ |
| Instance type | `t3.micro` (2 vCPU, 1 GiB RAM) |
| CPU credits | Standard mode |
| OS | Amazon Linux 2023 (AL2023), x86-64 |
| Package manager | DNF |
| Storage | 10 GiB gp3 EBS per instance |
| EBS encryption | Enabled |
| Delete on termination | Enabled |
| Application port | 8000 |
| Runtime | Docker Engine, one Deckard container per instance |

### 4.1 Container packaging and distribution

- Reuse the existing, locally tested `Dockerfile` and `.dockerignore`. The image uses `python:3.14-slim` and runs `uvicorn deckard.web:app` on `0.0.0.0:8000` as a non-root user. Its Docker health check probes `/health` over loopback. The Apps Script client is deployed separately through Google.
- Build and verify the release image with the cloud dependencies and runtime configuration. Publish it to a private Amazon ECR repository with an explicit version tag. Both EC2 instances pull the same release image.
- Use IAM instance-profile credentials for ECR authentication and pull. No GitHub token or permanent AWS access key on EC2.
- Use Docker restart policy for process/container recovery and ensure Docker starts on boot. The exact restart-policy value is an implementation detail to validate against the recovery requirement.
- No host-level application virtual environment, Kubernetes, ECS or Docker Compose.
- Run the application as a non-root container user; see Batch 5.

### 4.2 Bootstrap

EC2 User Data installs Docker and AWS CLI if needed, enables the runtime, authenticates to ECR, pulls the approved image version, retrieves required application configuration securely (including the Gmail and owner keys for the demo), starts the container on port 8000 and configures monitoring. Do not embed secret values in User Data. Configure CloudWatch Agent for host metrics and Docker `awslogs` for application logs as described in Batch 6.

Validate bootstrap ordering: ECR image must exist, IAM permissions must be usable, secrets and required database schema must be ready before application startup. Define an implementation sequence that satisfies these dependencies without manual secret exposure. Verify actual memory usage and disk capacity; a larger instance type requires approval if needed.

## 5. Batch 3 — High Availability & CloudFront (revised approved version)

### 5.1 CloudFront

| Setting | Approved value |
|---|---|
| Distributions | One |
| Public entry point | AWS-provided CloudFront domain |
| Viewer protocol policy | Redirect HTTP to HTTPS |
| Certificate | Default CloudFront certificate |
| Origin | ALB DNS name |
| Origin protocol | HTTP only |
| Cache policy | Managed `CachingDisabled` |
| Origin request policy | Managed `AllViewerExceptHostHeader` |
| Allowed methods | All seven supported HTTP methods (GET, HEAD, OPTIONS, PUT, POST, PATCH, DELETE) |

No custom domain, Route 53, Lambda@Edge or CloudFront Functions. Disable CDN caching of application responses, including login, history and report pages. The approved origin request policy forwards the add-on's `Authorization: Bearer` header and the browser's `deckard_session` cookie. Verify delivery of the Gmail POST body (`message/rfc822` or reduced `application/json`), regular uploads, and the sign-in redirect back to `/report/<scan_id>` through the CloudFront HTTPS URL.

### 5.2 Origin protection

- Restrict ALB ingress using the AWS-managed CloudFront origin-facing prefix list.
- Configure a custom origin header with a secret value on CloudFront; ALB listener forwards only requests with a matching header. Default listener action returns HTTP 403.
- Never commit the header secret. Protect Terraform state and plan files containing it.
- Direct internet access to ALB must be blocked. Direct ALB access may fail at the network layer rather than return 403; verify both network and listener protections appropriately.
- Viewer-to-CloudFront communication is HTTPS for the browser and Gmail add-on. CloudFront-to-ALB and ALB-to-EC2 use HTTP and carry application traffic, including the demo keys and session cookie. Restrict the deployment to the synthetic-data demonstration and use dedicated demo credentials.

### 5.3 Application Load Balancer and target group

| Setting | Approved value |
|---|---|
| ALB name | `deckard-alb` |
| Scheme | Internet-facing |
| Subnets | Public A and Public B |
| Listener | HTTP 80 |
| Target group | `deckard-target-group` |
| Target type | Instance |
| Target protocol / port | HTTP 8000 |
| Targets | Both fixed EC2 instances |
| Routing | Round Robin |
| Stickiness | Disabled |

### 5.4 Health checks

| Setting | Approved value |
|---|---|
| Protocol | HTTP |
| Path | `/health` |
| Interval | 15 seconds |
| Timeout | 5 seconds |
| Healthy threshold | 2 |
| Unhealthy threshold | 2 |
| Success matcher | HTTP 200 |

The existing `/health` endpoint is a liveness check for the app. It returns HTTP 200 independently of database and cache connectivity. Verify it through the ALB target group. Test PostgreSQL availability separately with an actual scan and history retrieval.

### 5.5 Failover and recovery

- ALB routes new requests to healthy targets after detecting a failure.
- Use two fixed EC2 instances; no Auto Scaling Group and no automatic replacement of a failed EC2 instance.
- Docker restart policy handles container/process failures, not complete machine failure.
- Restore failed EC2 manually; the ALB returns it to service after successful health checks.
- Failover is not instantaneous; in-flight requests and requests before health-state convergence can fail. When all targets are unhealthy, ALB can fail open.
- Demonstrate by stopping one EC2, observing health/alarms, performing a scan through CloudFront using the remaining server, and restarting the stopped instance.
- RDS remains Single-AZ; this design provides application-tier HA, not full end-to-end HA.

## 6. Batch 4 — Database

### 6.1 RDS configuration

| Setting | Approved value |
|---|---|
| Engine | PostgreSQL 16 |
| Database name | `deckard` |
| Instance class | `db.t3.micro` |
| Deployment | Single-AZ |
| Port | 5432 |
| Storage | 20 GiB gp3 |
| Storage encryption | Enabled; AWS-managed key |
| Storage autoscaling | Disabled |
| DB subnet group | Private A and Private B |
| Publicly accessible | False |
| Automated backup retention | 1 day |
| Deletion protection | Disabled |
| Final snapshot on deletion | Disabled |

No read replicas, RDS Proxy or Multi-AZ deployment. The earlier exclusion of ElastiCache is superseded by approved Batch 7. Database destruction intentionally deletes demonstration history; verify no retained billable backups or snapshots after cleanup.

### 6.2 Application integration

- PostgreSQL is the persistent source of truth for cloud scan history and results.
- Keep SQLite for local development, selected through environment configuration; use PostgreSQL in AWS.
- Extend `deckard/history.py` for PostgreSQL while preserving the current SQLite path. Preserve `scans` and the owner-only `reports` records with their current semantics, including owner, source and input mode. Persist each owned scan summary and its full report in one transaction. Keep history, sender-history lookups and report access scoped to the authenticated owner, with a separate anonymous history. The full report stores rule results and evidence excerpts. Keep raw message bodies and attachment bytes out of persistent storage.
- Do not add a heavyweight ORM or unnecessary abstraction layers.
- Initialize schema automatically using simple SQL, safely repeatable and protected against simultaneous initialization by the two servers. No Alembic or complex migration framework.
- Establish TLS connections to PostgreSQL with certificate verification. Use an appropriate RDS CA trust bundle.
- Separate database administrator credentials from the dedicated least-privilege application user. Application runtime must not receive administrator credentials. Define a safe provisioning/bootstrap mechanism for the application user and schema; exact implementation remains to be validated.

## 7. Batch 5 — Security & IAM

### 7.1 Identities and permissions

Separate deployment identity, EC2 runtime role and PostgreSQL application identity. Apply least privilege. Do not attach `AdministratorAccess` to the runtime role.

Create one IAM role named `deckard-ec2-role` and attach it to both instances via an instance profile. Grant only necessary permissions:

| Service | Purpose |
|---|---|
| ECR | Authenticate and pull the approved private image |
| CloudWatch | Publish approved custom host metrics and application logs |
| Systems Manager | Support Session Manager connectivity |
| Secrets Manager | Retrieve designated application credentials for the database, cache, owner sign-in and Gmail add-on |

Scope permissions to specific resources wherever supported; account for service actions that require wildcard resources. Use temporary instance-profile credentials; no static access keys. Do not grant runtime access to the database administrator secret.

### 7.2 Administrative access

- Use AWS Systems Manager Session Manager instead of SSH. No public TCP 22 or SSH key management.
- Verify SSM Agent availability and outbound connectivity on AL2023.
- Require IMDSv2. Retrieve service credentials from the host; the application container does not need direct metadata access. Validate metadata isolation and host access.
- Deployment uses the existing `deckard` AWS CLI profile with temporary credentials. It was configured with broad administrator privileges; restrict deployment permissions as far as feasible and do not confuse them with runtime permissions.
- IAM enforces permissions independently of local tooling and approval gates.

### 7.3 Secrets and encryption

Use AWS Secrets Manager for application database, cache, owner sign-in and Gmail add-on credentials, with separate administrator and application database secrets. Use RDS-managed administrator credentials where supported. Retrieve secrets at runtime through the host and pass necessary settings securely to the container. Never print secret values or include them in repository files, images or User Data. Protect any local secret material and state. No Vault or custom KMS keys.

Both EC2 containers use the same `DECKARD_OWNER_KEY`, `DECKARD_ADDON_KEY` and `DECKARD_OWNER_ID` (default `owner`). Use distinct random values for the two keys. Both targets derive the same browser-session signing key from the owner key, with ALB stickiness disabled. Keep secure cookies enabled by leaving `DECKARD_COOKIE_SECURE` unset in AWS. Configure the matching add-on key in Apps Script Script Properties.

| Path / data | Approved protection |
|---|---|
| Browser → CloudFront | HTTPS |
| Gmail add-on → CloudFront | HTTPS |
| CloudFront → ALB | HTTP (demo only) |
| ALB → EC2 | HTTP (demo only) |
| EC2 → RDS | TLS with certificate verification |
| EC2 → ElastiCache | TLS and authentication |
| EBS / RDS / ElastiCache storage | Encryption at rest using service-managed/default AWS keys as applicable |
| Application secrets (database, cache, owner and add-on) | Secrets Manager |

### 7.4 Container security

- Non-root application user.
- No privileged mode or Docker socket exposure.
- No secrets baked into images.
- Versioned image, not `latest`.
- Host retrieves secrets; avoid direct container access to instance metadata.

### 7.5 Terraform and repository security

Use local Terraform state for simplicity; store it securely and maintain a protected backup. State and plan files can contain plaintext sensitive values, including the origin-header secret. Terraform `sensitive` marking is not encryption.

Commit Terraform source (`.tf`), `.terraform.lock.hcl`, Dockerfile and non-sensitive documentation. Exclude state and backups, saved plans, `.terraform/`, AWS credentials, secret-bearing variable files and `.env` files, and any secret outputs from Git. Ensure private repository visibility.

### 7.6 Excluded security services

No AWS WAF, GuardDuty, Security Hub, Shield Advanced, dedicated CloudTrail trail, CloudTrail Lake, Vault or custom KMS keys. Built-in CloudTrail Event History remains available without provisioning a dedicated trail. No additional security services without approval.

## 8. Batch 6 — Observability

Amazon CloudWatch is the central observability solution. Use built-in service metrics where possible, four planned host custom metrics, structured application logs, ten alarms, one SNS topic and one custom dashboard. Do not remove or modify AWS default monitoring views.

### 8.1 EC2 metrics

| Metric | Collection |
|---|---|
| `CPUUtilization` | EC2 Basic Monitoring |
| `StatusCheckFailed` | Built-in EC2 status checks |
| `NetworkIn`, `NetworkOut` | EC2 Basic Monitoring |
| `CPUCreditBalance` | Built-in burstable-instance metric |
| `mem_used_percent` | CloudWatch Agent, 60 seconds |
| `disk_used_percent` | CloudWatch Agent, 60 seconds, root filesystem only |

Most basic EC2 metrics use five-minute periods; status checks have their own cadence. No paid EC2 Detailed Monitoring or high-resolution custom metrics. Configure only necessary metric dimensions so the agent does not create unintended additional billable time series. Four custom series are intended (RAM and root disk for each instance); verify actual emitted series.

### 8.2 ALB metrics

Use the built-in `AWS/ApplicationELB` metrics:

| Metric | Purpose |
|---|---|
| `RequestCount` | Requests processed by ALB |
| `HealthyHostCount` | Healthy application targets |
| `UnHealthyHostCount` | Unhealthy application targets |
| `HTTPCode_Target_2XX_Count` | Successful application responses |
| `HTTPCode_Target_4XX_Count` | Application client-error responses |
| `HTTPCode_Target_5XX_Count` | Application server-error responses |
| `HTTPCode_ELB_5XX_Count` | ALB-generated server errors |
| `TargetResponseTime` | Target response latency |
| `TargetConnectionErrorCount` | Target connection failures |

Use appropriate CloudWatch dimensions, periods and statistics for each metric. Distinguish target-generated and ALB-generated errors.

### 8.3 RDS metrics

Use built-in `AWS/RDS` metrics: `CPUUtilization`, `DatabaseConnections`, `FreeableMemory`, `FreeStorageSpace`, `ReadLatency`, `WriteLatency`. No Enhanced Monitoring or additional paid advanced database monitoring.

### 8.4 CloudFront metrics

Use built-in `AWS/CloudFront` metrics: `Requests`, `BytesDownloaded`, `4xxErrorRate`, `5xxErrorRate`, `TotalErrorRate`. CloudFront metrics are queried in `us-east-1`; regional workload metrics are in `eu-north-1`. Display both regions in one dashboard. No paid additional CloudFront metrics.

### 8.5 Application logging

Use Python's standard `logging` library and structured JSON to stdout/stderr. Configure Docker `awslogs` logging driver to send container logs directly to CloudWatch Logs. Do not duplicate application-log collection through the host agent.

| Setting | Approved value |
|---|---|
| Log group | `/deckard/application` |
| Streams | One distinct stream per EC2 instance |
| Retention | 7 days |
| Format | Structured JSON |
| Minimum level | INFO |
| Query mechanism | CloudWatch Logs Insights |

Create the log group through Terraform before container startup. Configure stream identity, region and necessary write permissions. Record UTC timestamp, level, event and instance identifier, plus scan ID, duration, risk score and verdict where relevant and safe.

| Event | Level |
|---|---|
| Application startup / shutdown | INFO |
| Scan started / completed | INFO |
| Invalid input | WARNING |
| Analyzer failure | ERROR |
| Database connection failure | ERROR |
| Unhandled exception | ERROR |
| `cache_hit`, `cache_miss` | INFO |
| `cache_error` | WARNING |

Example (illustrative only):

```json
{"timestamp":"2026-12-06T18:30:00Z","level":"INFO","event":"scan_completed","scan_id":"a7b2c9d1-...","instance_id":"i-0123456789abcdef0","risk_score":75,"verdict":"PHISHING","duration_ms":124}
```

Never log raw email content, sensitive evidence, credentials, connection strings, secret headers or other secrets. Sanitize exceptions and request logging, including framework access logs. Verify that logging failures do not expose secrets or undermine the intended application behavior.

Example Logs Insights query:

```
fields @timestamp, instance_id, event, @message
| filter level = "ERROR"
| sort @timestamp desc
| limit 50
```

### 8.6 CloudWatch alarms

| Alarm | Approved condition | Count |
|---|---|---:|
| Unhealthy Target | At least one unhealthy target for 1 minute | 1 |
| No Healthy Targets | Zero healthy targets for 1 minute | 1 |
| EC2 Status Check Failed | Failed status check, per instance | 2 |
| EC2 High CPU | Above 80% for 10 minutes, per instance | 2 |
| EC2 High Memory | Above 85% for 5 minutes, per instance | 2 |
| ALB Server Errors | At least 5 ALB/target 5xx errors in 1 minute | 1 |
| RDS Low Storage | Less than 2 GiB free | 1 |
| **Total** | | **10** |

Use metric math if needed to combine ALB and target 5xx counts into one alarm. Explicitly configure missing-data treatment per alarm: distinguish missing traffic metrics from missing health/host telemetry. Confirm thresholds and metric dimensions in actual tests. No additional ElastiCache alarms in the approved baseline.

### 8.7 Notifications

Create one SNS topic named `deckard-alerts` for email notifications from CloudWatch alarms. Use the user's supplied email as a deployment input; do not invent or hardcode an address. Confirm the SNS email subscription before testing. Demonstrate alarm activation and recovery; configure notification actions consistently with the demonstration needs.

### 8.8 Dashboard

Create a single custom CloudWatch dashboard named `Deckard-Overview` using Terraform. It supplements, not replaces, AWS's built-in dashboards. Include:

- Healthy target count, request count, response time and server errors.
- EC2 CPU, RAM, root disk, network, status checks and CPU credit balance.
- ALB response status counts, latency and connection errors.
- RDS CPU, connections, memory, free storage and read/write latency.
- CloudFront traffic and error rates (metric region `us-east-1`).
- ElastiCache metrics and hit ratio specified in Batch 7.
- Alarm status and recent application logs or a Logs Insights query widget.

Dashboard examples in the design conversation were illustrative only; never represent fabricated sample values as measurements.

### 8.9 Exclusions and cost controls

No Grafana, Prometheus, X-Ray, OpenTelemetry, OpenSearch, dedicated CloudTrail trail, ALB access-log bucket, CloudFront access logs, paid detailed monitoring or high-resolution metrics. One dashboard, one application log group, two application log streams, four intended custom metric series, ten alarms and one SNS topic. Verify pricing and actual metric series count rather than assuming free usage.

## 9. Batch 7 — ElastiCache & Performance

ElastiCache is an approved optional-assignment bonus that is now part of the implementation scope. It must remain a non-critical optimization, not a persistent data store or availability dependency.

### 9.1 Service configuration

| Setting | Approved value |
|---|---|
| Name | `deckard-cache` |
| Engine | Valkey |
| Deployment | Serverless |
| Region | `eu-north-1` |
| Subnets | Existing private subnets |
| Security group | `deckard-cache-sg` |
| Inbound | EC2 SG, TCP 6379 |
| Public access | Disabled |
| Encryption in transit / at rest | Enabled |
| Authentication | Required; application credential in Secrets Manager |
| Backups | Disabled |
| Python client | `redis-py` |
| Local development | Cache disabled |

Validate the exact supported Valkey Serverless authentication/user-group mechanism and service networking requirements before implementation. Do not silently broaden network access or substitute a different engine or deployment type. Configure suitable usage limits within supported service constraints and budget; exact limits were not approved and must be validated.

### 9.2 Cache behavior

- Cache reusable detection results for identical input, not the raw email or the full user-specific scan record.
- Derive cache keys from SHA-256 of the original email content together with the detection-engine version and rule/configuration version. The key format must deterministically change when detection behavior changes; exact serialization and versioning implementation remain to be specified from the repository.
- TTL: 60 minutes (3,600 seconds).
- PostgreSQL remains the authoritative persistent history store.
- Every scan, including a cache hit, receives a new UUID and UTC timestamp and is saved as a new scan-history record in RDS.
- On hit, reuse only the cached analysis and skip running the detection engine again.
- On miss, run the existing detection engine unchanged, cache the reusable result, then persist the new scan record.
- Do not store raw emails or user-specific scan metadata in the cache. Inspect actual result/evidence fields for sensitive content before choosing the cached representation. Preserve the output contract without introducing sensitive cross-user leakage.
- Validate cache eligibility for incomplete, failed, non-deterministic or time-dependent results before reuse. If Gmail inputs are cached, define eligibility and key identity for full MIME and reduced JSON explicitly. Keep different parsing modes distinct, and preserve the limited-coverage result for reduced input.
- Build the stored report and its history metadata from the current scan and authenticated owner on every request, including a cache hit. Only reusable detection data is eligible for the cache.

```mermaid
flowchart TD
    A[Email upload] --> B[Compute versioned SHA-256 key]
    B --> C{Cache lookup}
    C -->|Hit| D[Reuse analysis]
    C -->|Miss or unavailable| E[Run detection engine]
    E --> F[Best-effort cache write when eligible]
    F --> G[New UUID and timestamp]
    D --> G
    G --> H[Persist new scan record to RDS]
    H --> I[Return result]
```

### 9.3 Failure isolation

Cache read/write/authentication/connection errors must not prevent normal scanning or RDS persistence. Use short bounded connection and operation timeouts; exact values require testing. Log `cache_error` safely, fall back to normal detection and continue serving requests. Do not make cache availability mandatory for ALB health checks. Do not require ElastiCache for local development.

### 9.4 Monitoring

Extend `Deckard-Overview` with built-in ElastiCache metrics where supported by the selected serverless deployment:

| Metric | Purpose |
|---|---|
| `CacheHits` | Successful cache lookups |
| `CacheMisses` | Unsuccessful cache lookups |
| Cache hit ratio | Metric math: hits / (hits + misses), when denominator is nonzero |
| `BytesUsedForCache` | Cache data volume |
| `CurrConnections` | Active connections |
| `ElastiCacheProcessingUnits` | Serverless processing consumption |

Verify actual metric names and dimensions for Valkey Serverless before constructing widgets. Add `cache_hit`, `cache_miss` and `cache_error` events to existing application logs. No new dashboard or alarms.

### 9.5 Performance demonstration

Measure the actual application with and without cache using identical synthetic email samples. Compare first-request misses and repeated-request hits under equivalent conditions, ideally across both EC2 servers. Report detection processing time and end-to-end response latency separately; persistence still occurs on every scan. Verify equivalent detection outputs apart from scan-specific metadata. Demonstrate cache failure fallback and expiry/version invalidation.

Record sample count, method, conditions and actual measurements. Report latency reduction and speedup only when supported by measured results. No guaranteed improvement: the rule-based engine may already be faster than a network cache for small messages. If performance gains are negligible or negative, document that finding accurately.

## 10. Budget and account constraints

The final approved internal budget remains USD 34, including CloudFront and ElastiCache. USD 100 is the assignment's absolute spending ceiling, not permission to spend up to that amount. No paid-plan upgrade. Use the existing `Deckard-Budget` budget for December 2026, with unblended costs, credits excluded, and actual-spend email alerts at 25%, 50%, 75%, 90% and 100%. No budget-triggered automated actions, SNS or chatbot for the budget itself; the approved SNS topic is for operational alarms, not budget alerts.

| Alert percentage | Amount (USD) |
|---|---:|
| 25% | 8.50 |
| 50% | 17.00 |
| 75% | 25.50 |
| 90% | 30.60 |
| 100% | 34.00 |

Budget notifications are not a hard spending cap and can be delayed. Monitor actual usage, credit consumption and forecast costs. Do not rely on credits to hide resource consumption. Verify budget configuration in the actual account before deployment.

### 10.1 Planning estimates (not verified billing quotes)

The budget discussion used the following approximate low-traffic on-demand estimates, before credits. These are historical planning figures from the design conversation, not validated current regional prices or guarantees.

| Resource | 24 hours | 7 days | 30 days |
|---|---:|---:|---:|
| Two EC2 t3.micro | $0.52 | $3.63 | $15.55 |
| Two EBS volumes | $0.06 | $0.39 | $1.68 |
| ALB base charge | $0.57 | $4.02 | $17.21 |
| Four estimated public IPv4 addresses | $0.48 | $3.36 | $14.40 |
| RDS instance | $0.46 | $3.19 | $13.68 |
| RDS storage | $0.08 | $0.56 | $2.40 |
| Valkey Serverless | ~$0.22 | ~$1.54 | ~$6.60 |
| Secrets Manager | ~$0.04 | ~$0.28 | ~$1.20 |
| ECR | ~$0.01 | ~$0.03 | ~$0.15 |
| CloudFront, CloudWatch, SNS | Assumed near $0 at low usage | Assumed near $0 | Assumed near $0 |
| Approximate total (rounded line items) | $2.44 | $17.00 | $72.87 |
| Conservative planning allowance | ~$3 | ~$21 | ~$90 |

The conservative allowance suggests roughly 11 continuous days within USD 34, assuming that the actual cost matches the allowance. Recalculate with current Stockholm rates, actual secret count, Valkey minimum billed capacity, ALB LCUs and public IP count, cross-AZ and internet transfer, requests, monitoring, ECR, backups, and taxes where applicable. Some resources continue billing while EC2 instances are stopped. Free allowances and account credits must be verified, not presumed.

Terminate or destroy unnecessary billable resources during development. Run `terraform destroy` with explicit approval when finished and verify that all project resources are removed, including any ECR images/repository, EBS volumes, database snapshots/backups, logs, cache, ALB, CloudFront, SNS and secrets as applicable. Check for scheduled secret deletion or other asynchronous cleanup rather than assuming immediate deletion. Do not delete unrelated account resources.

## 11. Implementation and verification gates

The following are implementation checks derived from the approved design, not authorization to add infrastructure or alter architecture.

### 11.1 Before implementation / provisioning

- Use the existing Dockerfile, app entrypoint, liveness endpoint and Gmail add-on as the implementation baseline. Rebuild and test the image after adding the PostgreSQL, cache and JSON logging integration. Verify the current output schema and both anonymous and owner-bound persistence paths.
- Verify current AWS Free Plan eligibility, remaining credits, region availability, service quotas and current costs for every approved service. Do not upgrade if any service is unavailable; report the blocker for user decision.
- Confirm `t3.micro` and `db.t3.micro` availability, PostgreSQL 16 support, Valkey Serverless authentication and port requirements, CloudFront origin-facing prefix list weight/quota, and ECR/Secrets Manager/SSM/CloudWatch/SNS eligibility.
- Verify the existing account budget and private GitHub repository. Do not add another payment method. The user previously reported that a card was added during registration and could not be removed through the available UI; this is a known assignment-compliance concern, not authorization to modify billing settings. Confirm the appropriate resolution with the user.
- Inspect Terraform provider support for approved resources, configure region handling for CloudFront metrics, and define safe resource dependency ordering and bootstrap steps.
- Resolve secure database-user/schema initialization, secret retrieval for both EC2 containers and origin-header secret handling. Keep credentials out of User Data and Git.
- Keep implementation choices within the approved design; report necessary deviations for approval.

### 11.2 Deployment sequence (dependency guidance, not an approved batch schedule)

1. Prepare and test application changes locally, including PostgreSQL compatibility, caching, JSON logging and the Docker image.
2. Prepare Terraform configuration and validate/format it; review a plan and estimated cost before provisioning.
3. Establish prerequisite resources and image availability before EC2 bootstrap. A staged Terraform deployment may be necessary for ECR image publication and database-user initialization; document the exact sequence before execution.
4. Deploy and validate the application tier, ALB, CloudFront, persistence, cache and monitoring according to their dependencies.
5. Configure and install the Gmail Apps Script test deployment after the CloudFront HTTPS URL is available. Run the cloud and live Gmail acceptance tests and capture real evidence. Destroy and verify cleanup after authorized testing/demo.

No infrastructure was provisioned or inspected as part of authoring this specification. No commands in this document constitute deployment approval.

## 12. Acceptance and demonstration criteria

| Area | Required verification |
|---|---|
| Build / local | Re-run detection and Gmail add-on tests after cloud integration. Verify local SQLite, disabled local cache and startup of the updated Docker image |
| Infrastructure | Terraform validates and produces expected resources only; two EC2 instances in distinct AZs; private RDS/cache; no ASG or NAT |
| Public access | CloudFront HTTPS works; HTTP redirects; direct ALB bypass is blocked; EC2 and DB/cache cannot be accessed directly from the internet |
| Application | Upload synthetic email, receive correct detection report, and retrieve persisted history |
| Shared persistence | Both EC2 instances can read and write the same PostgreSQL history. Verify that an owner session and its stored report work through either target and remain available after one instance stops |
| Gmail add-on | In a live Gmail test deployment, scan a synthetic message through CloudFront HTTPS. Verify the card, MIME or limited-coverage input mode, the exact report link after owner sign-in, and absence of the scan from anonymous history |
| Availability | Both targets healthy; stop one EC2; observe health transition and alarm; successfully scan through CloudFront using the surviving target; restart and verify recovery |
| Container recovery | Confirm restart policy restores service after a process/container failure and after instance restart |
| Security | Least-privilege runtime role; SSM access; IMDSv2; no public SSH; TLS verification for RDS/cache; no secrets in Git/image/User Data/logs |
| Monitoring | Verify EC2 health, CPU, RAM, disk, ALB request and response counts, errors, RDS and CloudFront metrics; dashboard and Logs Insights reflect real activity |
| Notifications | Confirm SNS subscription; trigger a controlled alarm and verify notification/recovery behavior |
| Cache | Demonstrate miss, hit, new history record per scan, expiry/version invalidation, and fallback when cache is unavailable |
| Performance | Compare measured latency with and without cache; report honest results and conditions |
| Cleanup | Authorized `terraform destroy`; verify removal of project resources and investigate any residual charges |
| Submission | Private repository with source, Terraform, documentation, actual relevant screenshots and reproducible demonstration instructions |

### Live Gmail setup and verification

1. Set the CloudFront HTTPS origin in `DECKARD_ORIGIN` and update the Apps Script manifest's `urlFetchWhitelist`, `openLinkUrlPrefixes` and `logoUrl`. Set `DECKARD_ADDON_KEY` in Script Properties to match the server configuration.
2. Install and authorize the Apps Script Test Deployment. Open a synthetic email and click **Scan with Deckard**. Record whether Gmail provides original MIME or the add-on uses reduced JSON. In reduced mode, verify that the card and report show limited coverage.
3. Click **See Full Analysis** from a signed-out browser. Sign in and verify that the redirect opens the exact report with the same score. Verify its presence in the owner history and its absence from the anonymous history.

Use controlled synthetic input and avoid deliberately disruptive load outside the project. Do not present simulated metrics as evidence. Distinguish an intentional stopped instance from an AWS system-level status-check failure in the demonstration.

## 13. Known limitations and superseded decisions

### 13.1 Known limitations

- RDS Single-AZ is a single point of failure; full system HA is not claimed.
- Fixed EC2 instances do not automatically replace failed machines. Docker restarts containers; ALB only redirects traffic after health-state convergence.
- HTTPS terminates at CloudFront. Origin and application-tier HTTP links are unencrypted. Use synthetic messages only. The existing owner sign-in and add-on bearer key protect owner flows. The web upload and anonymous history remain public.
- CloudFront deployment/deletion may take time and affect the Terraform demonstration sequence.
- No guaranteed cache speedup. Verify deterministic result reuse, sensitive evidence handling, and actual performance.
- Local Terraform state may contain secrets. Protect files and backups even when variables are marked sensitive.
- The live Gmail test still needs to establish whether `getRawContent()` works with the existing action scope. Local tests cover the reduced-input fallback.
- Free Plan availability, cost estimates, IAM restrictions and remaining credits still need account verification. The cloud persistence, cache, logging and deployment paths still need implementation and verification.

### 13.2 Superseded decisions

| Earlier decision | Final approved decision |
|---|---|
| Ubuntu Server 24.04 LTS | Amazon Linux 2023 |
| Host Python virtual environment and systemd application service | Docker container with restart policy; host manages Docker runtime |
| Private GitHub source delivery to instances | Private ECR image distribution |
| Direct public ALB DNS endpoint for users | CloudFront HTTPS entry point; ALB origin access restricted |
| Three security groups | Four, including dedicated cache SG |
| No ElastiCache / deferred bonus | Valkey Serverless approved in Batch 7 |
| Dashboard without cache metrics | Same dashboard extended with ElastiCache metrics |
| Budget reconsideration after adding cache | USD 34 retained and approved |

### 13.3 Change control

All seven design batches and the USD 34 internal budget were approved in the planning conversation. The Docker and Gmail updates document the current local baseline and the requirements for preserving its behavior in AWS. Verification gates and suggested implementation safeguards clarify execution risks; they do not constitute additional approved architecture changes. If a service is unavailable on the Free Plan, the budget estimate fails, or the code cannot satisfy an approved requirement without a design change, report the discrepancy and obtain approval before substituting resources or expanding scope.
