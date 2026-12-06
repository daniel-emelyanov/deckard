# certs

`rds-global-bundle.pem` is the public Amazon RDS certificate bundle (all regions), used by the
container to verify the PostgreSQL server certificate and host name (`sslmode=verify-full`).

- Source: https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem
- Downloaded: 2026-12-07, 114 certificates, SHA-256
  `90a6f1a7978a1b1b096dca6c57511ca48d3b8cf052f8e704baf358f34ea2f21b`
- It contains only public CA certificates, no secrets. Vendored so the image build is
  reproducible and does not download anything at build time.
