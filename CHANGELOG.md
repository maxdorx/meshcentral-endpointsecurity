# Changelog

All notable changes to this project are documented here. The project follows [Semantic Versioning](https://semver.org/).

## 1.0.0 - 2026-12-16

First release. Requires MeshCentral 1.3.2 or newer.

- **BitLocker:** status, protectors and readiness. Enable (TPM-only, hardware test always on, preboot-policy and TPM guards), activation of volumes left waiting for activation by automatic device encryption, disable, suspend with a restart count, resume, recovery password rotation, data-volume auto-unlock, and Active Directory backup.
- **Recovery key escrow:** AES-256-GCM vault with a key file outside the database. Read-back and on-device verification before risky operations. History kept across rotation and device deletion. Dedicated reveal permission, mandatory reason, rate limit and audit. Key ID search. Import of MeshCentral's own collected keys.
- **TPM and Secure Boot:** readiness, version and lockout. Secure Boot state and 2023 certificate rollout status. TPM preparation and auto-provisioning.
- **Microsoft Defender:** status, signatures, threat history, scans, signature updates, preferences, exclusions and ASR rules, respecting passive mode, Tamper Protection and Group Policy/MDM ownership.
- **Windows Firewall:** profiles and local rules, with MeshAgent-lockout detection, Group Policy awareness, fresh-connection confirmation and automatic rollback through a SYSTEM scheduled task.
- **Fleet management:** dashboard, device Security tab, global and device-group policies, device exceptions, compliance evaluation, bulk operations, offline queue, opt-in automatic remediation, audit log mirrored to MeshCentral device events, CSV reports, and backup and restore with an optional passphrase-wrapped vault key.
- **Interface:** follows MeshCentral's classic and modern UI in light and dark mode.
- Verified against a real MeshAgent on Windows 11 24H2 with TPM 2.0 and Secure Boot; see "Tested with" in the README.
