"""One-time (repeatable) PostgreSQL setup for Deckard on RDS, run by the operator.

Creates the least-privilege application role and its schema with the RDS administrator account.
The app then creates its own tables at startup (deckard/history.py init_db).

Why from the operator's machine: RDS is private and the EC2 instance role must never read the
administrator secret (docs/DECISIONS.md C3). The operator reaches RDS through an SSM Session
Manager port forward via one app instance (no SSH, no public database), using their own
temporary AWS credentials to read both secrets. Secret values are never printed.

Usage (see docs/DEPLOYMENT.md, step 5):
  1. aws ssm start-session --profile deckard --region eu-north-1 --target <instance-id>
       --document-name AWS-StartPortForwardingSessionToRemoteHost
       --parameters host=<rds-endpoint>,portNumber=5432,localPortNumber=15432
  2. .venv/Scripts/python deploy/db_init.py --rds-endpoint <rds-endpoint>
       --admin-secret-arn <arn> --runtime-secret-arn <arn>

TLS: libpq connects to 127.0.0.1 (hostaddr) but verifies the certificate against the RDS host
name (host) with the RDS CA bundle, so verify-full still holds through the tunnel.
"""

import argparse
import json
import subprocess
from pathlib import Path

import psycopg
from psycopg import sql

ROOT = Path(__file__).resolve().parent.parent
CA_BUNDLE = ROOT / "certs" / "rds-global-bundle.pem"
APP_SCHEMA = "deckard"


def read_secret(arn: str, profile: str, region: str) -> dict:
    """Secret JSON via the AWS CLI (operator credentials). Output is captured, never printed."""
    result = subprocess.run(
        ["aws", "secretsmanager", "get-secret-value", "--secret-id", arn, "--query", "SecretString",
         "--output", "text", "--profile", profile, "--region", region],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        raise SystemExit(f"could not read secret {arn} (aws cli exit {result.returncode})")
    return json.loads(result.stdout)


def statements(app_user: str, app_password: str, database: str) -> list:
    user = sql.Identifier(app_user)
    return [
        # Role: login only, no CREATEDB/CREATEROLE, bounded connections. New roles are never
        # superusers; RDS's admin is not a superuser either, so it may not even state NOSUPERUSER
        # (verified after creation instead, see check_role).
        sql.SQL("DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = {name}) "
                "THEN CREATE ROLE {user} LOGIN; END IF; END $$").format(name=sql.Literal(app_user), user=user),
        # The password travels inside the TLS session; RDS does not log statements by default.
        sql.SQL("ALTER ROLE {user} WITH LOGIN NOCREATEDB NOCREATEROLE NOINHERIT "
                "CONNECTION LIMIT 20 PASSWORD {pw}").format(user=user, pw=sql.Literal(app_password)),
        # Database: only connect; nobody else (PUBLIC) gets default access.
        sql.SQL("REVOKE ALL ON DATABASE {db} FROM PUBLIC").format(db=sql.Identifier(database)),
        sql.SQL("GRANT CONNECT ON DATABASE {db} TO {user}").format(db=sql.Identifier(database), user=user),
        # Its own schema: owned by the admin, with USAGE + CREATE for the app. The app creates and
        # owns its tables there and nowhere else (PostgreSQL 15+ already denies CREATE on "public"),
        # but cannot drop or rename the schema. (AUTHORIZATION <app> would need the RDS admin to be
        # able to SET ROLE to the app role, which PostgreSQL 16 does not give a non-superuser.)
        sql.SQL("CREATE SCHEMA IF NOT EXISTS {schema}").format(schema=sql.Identifier(APP_SCHEMA)),
        sql.SQL("GRANT USAGE, CREATE ON SCHEMA {schema} TO {user}").format(schema=sql.Identifier(APP_SCHEMA), user=user),
        sql.SQL("ALTER ROLE {user} SET search_path = {schema}").format(user=user, schema=sql.Identifier(APP_SCHEMA)),
    ]


def check_role(conn, app_user: str) -> None:
    """Fail loudly if the app role has any administrative attribute."""
    row = conn.execute("SELECT rolsuper, rolcreatedb, rolcreaterole, rolbypassrls FROM pg_roles WHERE rolname = %s",
                       (app_user,)).fetchone()
    if row is None or any(row):
        raise SystemExit(f"app role {app_user} is missing or has admin attributes: {row}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Create the Deckard application role and schema on RDS.")
    parser.add_argument("--rds-endpoint", required=True, help="RDS host name (for TLS verification)")
    parser.add_argument("--admin-secret-arn", required=True, help="RDS-managed administrator secret")
    parser.add_argument("--runtime-secret-arn", required=True, help="Deckard runtime secret (db_user, db_password)")
    parser.add_argument("--local-port", type=int, default=15432, help="local end of the SSM port forward")
    parser.add_argument("--database", default="deckard")
    parser.add_argument("--admin-user", default="deckard_admin")
    parser.add_argument("--profile", default="deckard")
    parser.add_argument("--region", default="eu-north-1")
    args = parser.parse_args()

    admin = read_secret(args.admin_secret_arn, args.profile, args.region)
    runtime = read_secret(args.runtime_secret_arn, args.profile, args.region)

    with psycopg.connect(host=args.rds_endpoint, hostaddr="127.0.0.1", port=args.local_port,
                         dbname=args.database, user=admin.get("username", args.admin_user),
                         password=admin["password"], sslmode="verify-full", sslrootcert=str(CA_BUNDLE),
                         connect_timeout=10, application_name="deckard-db-init") as conn:
        for statement in statements(runtime["db_user"], runtime["db_password"], args.database):
            conn.execute(statement)
        conn.commit()
        check_role(conn, runtime["db_user"])
        version = conn.execute("SHOW server_version").fetchone()[0]
        ssl = conn.execute("SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()").fetchone()[0]
    print(f"ok: role {runtime['db_user']} and schema {APP_SCHEMA} ready (PostgreSQL {version}, TLS {ssl})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
