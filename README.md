# MeshCentral Endpoint Security

[![CI](https://github.com/maxdorx/meshcentral-endpointsecurity/actions/workflows/ci.yml/badge.svg)](https://github.com/maxdorx/meshcentral-endpointsecurity/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![MeshCentral](https://img.shields.io/badge/MeshCentral-1.3.2%2B-0b6e99.svg)](https://github.com/Ylianst/MeshCentral)

Endpoint Security is a free, open-source [MeshCentral](https://github.com/Ylianst/MeshCentral) plugin that manages BitLocker, TPM, Secure Boot, Microsoft Defender and Windows Firewall on Windows devices through the existing MeshAgent. No extra agent or cloud service is needed.

![Device list](docs/screenshots/01-devices.png)

| Module | What you can do |
|---|---|
| **BitLocker** | Status, encryption progress, methods and key protectors. Enable, disable, suspend, resume, rotate recovery passwords, enable auto-unlock and back up to Active Directory. Activates drives that Windows device encryption left waiting for activation. |
| **Recovery key escrow** | Encrypted server-side escrow. Keys stay available when devices are offline, lost or deleted, and old keys are kept. Keys are verified on the device before any change that could need them. |
| **TPM and Secure Boot** | TPM presence, version, readiness and lockout. Secure Boot state and the 2023 certificate update. TPM initialization. |
| **Microsoft Defender** | Protection status, signatures, threat history, scans, signature updates, settings, exclusions and attack surface reduction (ASR) rules. Works with Tamper Protection, third-party antivirus and Group Policy/MDM. |
| **Windows Firewall** | Profiles and rules. Create, change and delete local rules. Changes that would disconnect MeshAgent are refused or rolled back automatically. |

Also included: a dashboard and a **Security** tab on every device, global and device group policies with per-device exceptions, compliance checks, filters that can be combined, bulk actions, last known state for offline devices with a queue for when they reconnect, optional automatic remediation (off by default), permissions, an audit log, CSV reports, and backup and restore. The interface matches MeshCentral's classic and modern UI in light and dark mode.

<details>
<summary><strong>More screenshots</strong></summary>

Screenshots show demo data.

| | |
|---|---|
| ![Filtered device list](docs/screenshots/02-devices-filtered.png) | ![Recovery keys](docs/screenshots/04-recovery-keys.png) |
| Filters: BitLocker off and ready to enable, online | Escrowed recovery keys across the fleet, with history |
| ![Device overview](docs/screenshots/08-device-overview.png) | ![BitLocker](docs/screenshots/09-device-bitlocker.png) |
| Device overview and compliance checks | BitLocker drives, protectors and actions |
| ![TPM and Secure Boot](docs/screenshots/10-device-tpm-secureboot.png) | ![Defender](docs/screenshots/11-device-defender-threat.png) |
| TPM and Secure Boot status | Defender status, settings and ASR rules |
| ![Firewall](docs/screenshots/12-device-firewall.png) | ![Device recovery keys](docs/screenshots/13-device-recovery-keys.png) |
| Firewall profiles and rules | A device's recovery keys after a rotation |
| ![Bulk enable BitLocker](docs/screenshots/03-bulk-enable-dialog.png) | ![Enable BitLocker](docs/screenshots/16-enable-bitlocker-dialog.png) |
| Bulk action on selected devices | Enabling BitLocker on one device |
| ![Policies](docs/screenshots/05-policies.png) | ![Audit log](docs/screenshots/06-audit.png) |
| Global and device group policies | Audit log |
| ![Settings](docs/screenshots/07-settings.png) | ![Device history](docs/screenshots/15-device-history.png) |
| Settings, recovery key vault, backup and restore | Per-device history |
| ![Light mode](docs/screenshots/17-devices-light.png) | ![Classic UI](docs/screenshots/19-classic-device-overview.png) |
| Light mode | MeshCentral classic UI, night mode |

</details>

## Requirements

- **MeshCentral 1.3.2 or newer.** Releases are tested with MeshCentral 1.3.2.
- Plugins enabled in MeshCentral's `config.json`:

  ```json
  "settings": { "plugins": { "enabled": true } }
  ```

- **Managed devices:** Windows 10/11 Pro, Enterprise or Education, or Windows Server 2016 and newer, running the Windows MeshAgent as a service. Windows Server needs the BitLocker feature installed. Endpoint Security lists only Windows devices.

## Installation

1. In MeshCentral, open **My Server → Plugins → Download plugin** and enter:

   ```text
   https://raw.githubusercontent.com/maxdorx/meshcentral-endpointsecurity/endpointsecurity-current/config.json
   ```

2. Enable the plugin.
3. **Restart MeshCentral.** MeshCentral adds plugin modules to the agent core only at startup. Agents get the new core when they reconnect; until then, device requests time out.
4. Open **Security** in the main navigation, or the **Security** tab on a device.

The first start creates the vault key file `meshcentral-data/endpointsecurity/vault-keys.json`. **Back it up**, separately from the database. See [Recovery key escrow](#recovery-key-escrow).

### Upgrading

Select **Upgrade** next to the plugin under **My Server → Plugins**, then restart MeshCentral so agents get the new agent module. Records, policies, settings and escrowed keys are kept. The download URL is the same for every release because MeshCentral upgrades from the URL it was installed from.

### Manual installation

Download `release-assets/MeshCentral-EndpointSecurity.zip` and extract its `endpointsecurity` folder into `meshcentral-data/plugins/`, so that `meshcentral-data/plugins/endpointsecurity/endpointsecurity.js` exists. Then add the plugin in MeshCentral and restart.

### Removing

Disabling or deleting the plugin keeps its database records and the vault key file, so a reinstall finds all escrowed keys again. Delete `meshcentral-data/endpointsecurity/` only if the escrowed keys are no longer needed.

## Permissions

Permissions are set per user or user group, with device group and device overrides, under **My Server → Plugins → Permissions**. MeshCentral device group rights are always checked as well.

| Permission | Default | Also requires |
|---|---|---|
| View security status | allowed | Visibility of the device |
| Refresh security status | allowed | Visibility of the device |
| Manage BitLocker / TPM / Defender / Firewall | denied | **Run commands** right on the device group |
| View BitLocker recovery keys | denied | Visibility of the device; full server administrator if its device group was deleted |
| Manage security policies | denied | Edit rights on the device group; full server administrator for the global policy |
| Run bulk operations | denied | Per-device rights for every selected device |
| View audit history | denied | Only entries for devices the user can see |
| Backup and restore | denied | Full server administrator |

Settings, vault rotation, backup and restore are limited to full server administrators.

Every change is written to the plugin audit log and to the device's MeshCentral event log with the user, action, time, device and result. Audit logging is on by default and can be turned off in **Settings**. Turning it off or on is always logged.

## Recovery key escrow

- Recovery passwords are encrypted with AES-256-GCM and stored in the MeshCentral database. The decryption key is in a separate key file, so a copy of the database alone does not expose any keys.
- **Escrow verified:** the key was stored, read back, decrypted and matched what the device reported. **Device verified:** the device confirmed that the protector has that password.
- Before enabling BitLocker, rotating a recovery password or initializing the TPM, a recovery password for each affected drive is escrowed and device verified. If that fails, nothing is changed.
- Keys are never deleted. Rotated or removed protectors stay in the history, and devices deleted from MeshCentral keep their keys. Full administrators can reveal keys for devices whose device group was deleted. **Remove from list** on a deleted device also keeps its keys.
- **Active Directory copy (optional):** turn on **Save recovery keys to Active Directory automatically** in Settings. Devices need the Group Policy setting *Choose how BitLocker-protected operating system drives can be recovered* with *Save BitLocker recovery information to AD DS* (and the matching setting for fixed data drives). Each key is sent once, when a domain controller is reachable.
- Help desk lookup: search **Recovery keys** for the 8-character key ID shown on the BitLocker recovery screen.
- Every reveal is audited (unless audit logging is turned off). Each user can reveal at most 30 keys per hour.
- MeshCentral 1.3 itself collects recovery passwords in plain text as part of device information. The plugin imports them, which helps with devices that never come back online. It cannot change how MeshCentral stores them.
- **Back up `vault-keys.json`.** Without it, escrowed keys cannot be decrypted. A backup from Settings can include it, encrypted with a passphrase (scrypt and AES-GCM). Set `ENDPOINTSECURITY_VAULT_KEYFILE` to store the file elsewhere. In multi-server setups, all servers must use the same key file.

## Safety model

Risky operations are checked on the server and again on the device.

- **BitLocker:** the OS drive is encrypted only with TPM-only protection on a ready TPM, and the hardware test always runs, so encryption starts only after a restart that needs no PIN. Enabling is refused when Group Policy requires a startup PIN or key, when the drive has a PIN, password or startup key protector, when the TPM is missing, not ready or waiting for a restart, and when PowerShell is in Constrained Language Mode. Data drives are encrypted only after the OS drive is protected, so they can unlock automatically.
- **Drives waiting for activation** are not re-encrypted. A recovery password is escrowed and device verified, then a TPM protector is added and protection is turned on.
- **Firewall:** the device refuses block rules that match MeshAgent's connection to the server, outbound blocking without an allow rule for MeshAgent (the plugin can add one), and removal of the rule MeshAgent needs. Settings and rules owned by Group Policy or MDM are refused, and changes to RDP, WinRM or SSH rules need confirmation. Before each change, the device exports the firewall policy and schedules a SYSTEM task to restore it. The agent then opens a new connection to the server (existing connections survive new rules). If that connection does not succeed within the rollback timeout (180 seconds by default), the previous policy is restored.
- **Defender:** changes are refused when another antivirus is primary (passive or EDR block mode), for settings managed by Group Policy or MDM, and when Tamper Protection would block them. Whole drives cannot be excluded.
- **TPM:** clearing the TPM is not supported.
- **Disabling BitLocker** is never a bulk action and requires typing `DISABLE BITLOCKER`.
- **Automatic remediation** must be allowed in Settings and turned on per policy and per action. Each action runs at most once a day per device.

[docs/OPERATIONS.md](docs/OPERATIONS.md) covers daily use, recovery and troubleshooting. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) describes the design.

## Tested with

Each release passes the automated tests on Linux and Windows (see CI) and is tested on a real MeshAgent. Version 1.0.0 was tested with MeshCentral 1.3.2 and Windows 11 Enterprise 24H2 with TPM 2.0 and Secure Boot:

- BitLocker: activation after device encryption, escrow and device verification, restart without a PIN, rotation, suspend and resume, decryption, and enabling with the hardware test.
- Defender: signature updates, scans, settings, exclusions and ASR rules with Tamper Protection on.
- Firewall: rule and profile changes, lockout refusal, connection test and scheduled rollback.
- The offline queue, and the classic and modern UI in light and dark mode.

Active Directory backup and Group Policy-managed settings are covered by automated tests only.

## Storage

All data is stored in the MeshCentral database through MeshCentral's database API, so the plugin uses whichever database MeshCentral is configured with. Releases are tested on NeDB. Records use the types `esstate`, `eskey`, `espolicy`, `esexception`, `esaudit`, `essettings` and `esqueue`, and are scoped by MeshCentral domain.

## Development

```text
npm ci                      # install the development dependency (acorn, for the ES5 check)
npm run check               # agent module up to date + all tests
npm run check:powershell    # parse the agent scripts (Windows)
npm run build               # rebuild modules_meshcore/endpointsecurity.js from agent/
npm run package             # build the release ZIP (Windows PowerShell)
```

The agent module is generated: edit `agent/endpointsecurity.template.js` and `agent/ps/*.ps1`, then run `npm run build`. See [CONTRIBUTING.md](CONTRIBUTING.md) for the rules that keep agents safe and for the release procedure.

Patch management and CVE scanning are not included.

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
