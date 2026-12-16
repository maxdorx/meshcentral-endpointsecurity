# MeshCentral Endpoint Security

[![CI](https://github.com/maxdorx/meshcentral-endpointsecurity/actions/workflows/ci.yml/badge.svg)](https://github.com/maxdorx/meshcentral-endpointsecurity/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![MeshCentral](https://img.shields.io/badge/MeshCentral-1.3.2%2B-0b6e99.svg)](https://github.com/Ylianst/MeshCentral)

Endpoint Security is a free, open-source [MeshCentral](https://github.com/Ylianst/MeshCentral) plugin for managing the security posture of Windows devices through the MeshAgent you already run. It needs no additional agent and no cloud service.

![Fleet dashboard](docs/screenshots/dashboard-dark.png)

| Module | What you can do |
|---|---|
| **BitLocker** | Status, conversion progress, methods and key protectors. Enable, disable, suspend, resume, rotate recovery passwords, enable auto-unlock and back up to Active Directory. Activates volumes left "waiting for activation" by Windows automatic device encryption. Readiness checks for unattended devices. |
| **Recovery key escrow** | Encrypted, audited server-side escrow. Keys stay available when devices are offline, lost or deleted. Historical keys are kept. Keys are verified end to end before any risky operation. |
| **TPM and Secure Boot** | TPM presence, version, readiness and lockout. Secure Boot state and the 2023 Secure Boot certificate rollout. Safe TPM provisioning. |
| **Microsoft Defender** | Protection status, signatures, threat history, scans, signature updates, preferences, exclusions and attack surface reduction rules. Respects Tamper Protection, third-party antivirus and Group Policy/MDM. |
| **Windows Firewall** | Profiles and rules. Create, change and delete local rules with MeshAgent-lockout prevention and automatic rollback. |

Around the modules: a fleet dashboard and a **Security** tab on every device, global and device-group policies with per-device exceptions, compliance evaluation, bulk operations, last-known state for offline devices plus a reconnect queue, optional automatic remediation (off by default), granular permissions, audit history, CSV reports, and backup and restore. The interface follows MeshCentral's classic and modern UI, in light and dark mode.

<details>
<summary><strong>More screenshots</strong></summary>

| | |
|---|---|
| ![Device overview](docs/screenshots/device-overview-dark.png) | ![BitLocker](docs/screenshots/device-bitlocker-dark.png) |
| Device overview and compliance checks | BitLocker volumes, protectors and actions |
| ![Defender](docs/screenshots/device-defender-dark.png) | ![Firewall](docs/screenshots/device-firewall-dark.png) |
| Defender status, settings and ASR rules | Firewall profiles and rules |
| ![Recovery keys](docs/screenshots/recovery-keys-dark.png) | ![Policies](docs/screenshots/policies-dark.png) |
| Recovery key escrow and history | Global and device-group policies |
| ![Light mode](docs/screenshots/device-bitlocker-light.png) | ![Classic UI](docs/screenshots/classic-dark-device.png) |
| Light mode | MeshCentral classic UI, night mode |

</details>

## Requirements

- **MeshCentral 1.3.2 or newer.** Releases are tested against the current MeshCentral release, 1.3.2.
- Plugins enabled in MeshCentral's `config.json`:

  ```json
  "settings": { "plugins": { "enabled": true } }
  ```

- **Managed devices:** Windows 10/11 Pro, Enterprise or Education, or Windows Server 2016 and newer, running the Windows MeshAgent as a service. On Windows Server, BitLocker management needs the BitLocker feature installed. Other platforms appear on the dashboard as unsupported.

## Installation

1. In MeshCentral, open **My Server → Plugins → Download plugin** and enter:

   ```text
   https://raw.githubusercontent.com/maxdorx/meshcentral-endpointsecurity/endpointsecurity-current/config.json
   ```

2. Enable the plugin.
3. **Restart MeshCentral.** MeshCentral adds plugin modules to agent cores only when it starts. After the restart, agents receive the updated core when they reconnect. Until then, device requests time out with a hint about the core update.
4. Open **Security** in the main navigation, or the **Security** tab on a device.

The first start creates the recovery key vault key file at `meshcentral-data/endpointsecurity/vault-keys.json`. **Back this file up now**, separately from the database. See [Recovery key escrow](#recovery-key-escrow).

### Upgrading

Use **Upgrade** next to the plugin under **My Server → Plugins**, then restart MeshCentral so agents receive the new agent module. All records, policies, settings and escrowed keys are kept. The download address stays the same for every release, because MeshCentral reuses the address recorded at installation when it upgrades.

### Manual installation

Download `release-assets/MeshCentral-EndpointSecurity.zip` and extract its `endpointsecurity` folder into `meshcentral-data/plugins/`, so that `meshcentral-data/plugins/endpointsecurity/endpointsecurity.js` exists. Then add the plugin in MeshCentral and restart.

### Removing

Disabling or deleting the plugin keeps its database records and the vault key file, so a later reinstall finds every escrowed key again. Delete `meshcentral-data/endpointsecurity/` only if you are sure the escrowed keys are no longer needed.

## Permissions

Endpoint Security registers MeshCentral plugin permissions. Administrators can grant or deny them per user and user group, with device-group and device overrides, under **My Server → Plugins → Permissions**. MeshCentral's device-group rights are always checked as well.

| Permission | Default | Also requires |
|---|---|---|
| View security status | allowed | Visibility of the device |
| Refresh security status | allowed | Visibility of the device |
| Manage BitLocker / TPM / Defender / Firewall | denied | **Run commands** right on the device group |
| View BitLocker recovery keys | denied | **Full rights** on the device group (the rule MeshCentral uses for its own key display) and a recorded reason |
| Manage security policies | denied | Edit rights on the device group, or full server administrator for the global policy |
| Run bulk operations | denied | Per-device rights for every selected device |
| View audit history | denied | Entries are filtered to devices the user can see |
| Backup and restore | denied | Full server administrator |

Settings, vault rotation, backup and restore are limited to full server administrators.

## Recovery key escrow

- Recovery passwords are encrypted with AES-256-GCM and bound to their record. They are stored in the MeshCentral database, and the key that decrypts them lives in a separate key file. A copy of the database alone does not reveal any keys.
- A key is **escrow-verified** once it has been written, read back, decrypted and matched against what the device reported. It is **device-verified** once the device itself has confirmed that the protector with that ID has exactly that password.
- Before enabling BitLocker, rotating a recovery password or changing the TPM, Endpoint Security escrows and device-verifies a recovery password for the affected volumes. If it cannot, nothing is changed.
- Keys are never deleted by normal operation. Rotated or removed protectors stay in history, and devices deleted from MeshCentral keep their keys. Full administrators can reveal keys for devices whose device group was also deleted.
- Help desk lookup: search **Recovery keys** by the 8-character key ID shown on the BitLocker recovery screen.
- Every reveal requires a reason. The reason is written to the plugin audit log and the device's MeshCentral event log. Reveals are rate-limited to 30 per user per hour.
- MeshCentral 1.3 itself sends recovery passwords to the server in plaintext as part of device information. Endpoint Security can import them, which helps with devices that never come online again, but it cannot change MeshCentral's own storage.
- **Back up `vault-keys.json`.** Without it, escrowed keys cannot be decrypted. Settings → Backup can include it, wrapped with a passphrase (scrypt + AES-GCM). Set `ENDPOINTSECURITY_VAULT_KEYFILE` to keep the file elsewhere, for example on a mounted secret volume. In multi-server setups, every server must use the same key file.

## Safety model

Every risky operation has guards on the server and again on the device:

- **BitLocker never makes an unattended device wait at boot.** The operating system volume is enabled only with TPM-only protection on a ready TPM, and the BitLocker hardware test is never skipped: encryption starts only after a restart proves that the TPM unlocks the volume without a person. Enabling is refused when Group Policy requires a startup PIN or key, when a PIN, password or startup-key protector exists, when the TPM is missing, not ready or has a restart pending, and when PowerShell runs in Constrained Language Mode. Data volumes are encrypted only after the OS volume is protected, so they can unlock automatically.
- **Volumes waiting for activation** (encrypted by Windows automatic device encryption, but with no protector yet) are activated without re-encryption: a recovery password is escrowed and device-verified first, then the TPM protector is added and protection turned on.
- **Firewall changes cannot lock out MeshAgent.** The device refuses outbound block rules that would match MeshAgent's connection to the server, refuses to block outbound traffic by default without an allow rule for MeshAgent (it can create one), and refuses to remove the rule MeshAgent depends on. It also refuses to change settings or rules that Group Policy or MDM own, and asks for confirmation before touching RDP, WinRM or SSH rules. Each change first exports the complete firewall policy and arms a SYSTEM scheduled task that restores it. The agent then opens a **new** connection to the server, because existing connections survive new rules. Only after that does the server commit the change and disarm the rollback. Without a commit within the window (default 180 seconds), the previous policy is restored automatically.
- **Defender changes respect ownership.** Changes are refused when another antivirus is primary (passive or EDR block mode), for settings managed by Group Policy or MDM, and for protection-weakening changes that Tamper Protection would discard. Exclusions of whole drives are refused.
- **Clearing the TPM is not offered.**
- **Disabling BitLocker is never a bulk operation** and requires typing `DISABLE BITLOCKER`.
- Automatic remediation must be enabled in Settings *and* opted into per policy and per action. Each action runs at most once a day per device.

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) explains the design and the research behind it. [docs/OPERATIONS.md](docs/OPERATIONS.md) covers day-to-day use, recovery procedures and troubleshooting.

## Tested with

Each release runs the automated test suite on Linux and Windows (see CI), and is exercised against a real MeshAgent before publication. Version 1.0.0 was verified with MeshCentral 1.3.2 and a Windows 11 Enterprise 24H2 device with TPM 2.0 and Secure Boot:

- activation of automatic device encryption, escrow and on-device verification, unattended restart, rotation with history, suspend and resume, decryption, and enabling with the hardware test followed by encryption;
- Defender signature updates, scans, preferences, exclusions and ASR rules, with Tamper Protection on;
- firewall rule and profile changes with lockout refusal, fresh-connection commit and scheduled rollback;
- the offline queue, and the classic and modern MeshCentral UI in light and dark mode.

Active Directory backup and Group Policy-managed settings are covered by automated tests only.

## Storage

All data lives in the MeshCentral database and is accessed through MeshCentral's own database API, so the plugin runs on the backend MeshCentral is configured with. Releases are tested on NeDB. Records use the types `esstate`, `eskey`, `espolicy`, `esexception`, `esaudit`, `essettings` and `esqueue`, and are scoped by MeshCentral domain.

## Development

```text
npm ci                      # install the development dependency (acorn, for the ES5 check)
npm run check               # agent module up to date + all tests
npm run check:powershell    # parse the agent scripts (Windows)
npm run build               # rebuild modules_meshcore/endpointsecurity.js from agent/
npm run package             # build the release ZIP (Windows PowerShell)
```

The agent module is generated: edit `agent/endpointsecurity.template.js` and `agent/ps/*.ps1`, then run `npm run build`. See [CONTRIBUTING.md](CONTRIBUTING.md) for the rules that keep agents safe and for the release procedure.

Patch management and CVE scanning are not included. The operation catalog, the agent operation whitelist and the per-area snapshot model are designed so they can be added later as further areas.

## Security

Please report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
