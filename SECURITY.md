# Security policy

## Development status

This repository is under development. No production-ready firmware is available or authorized for installation. Automated test success is not proof of production security.

## Device privacy and CI boundaries

- Never commit device passwords, Wi-Fi credentials, DNS API tokens, VPN identities or private keys, customer records, live configuration backups, or production logs.
- Device-specific secrets must be provisioned locally after installation, not embedded in source code, firmware, public artifacts, or CI.
- CI must use disposable off-device environments, synthetic records, and least-privilege permissions. Do not connect production routers to public CI or deploy from untrusted contributions.
- Review source and dependencies, preserve applicable license notices, and verify build provenance before distributing firmware.
- Keep management access restricted and require device-local authentication. Do not expose management services directly to the WAN.

## Reporting vulnerabilities

Do not post credentials, customer records, or exploitable sensitive details in public issues. Use GitHub private vulnerability reporting if enabled, or arrange a private communication channel with the repository owner before sharing details.
