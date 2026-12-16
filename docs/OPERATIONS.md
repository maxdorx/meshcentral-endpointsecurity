# Operations guide

## First steps after installation

1. Restart MeshCentral so the agent module is included in agent cores.
2. Back up `meshcentral-data/endpointsecurity/vault-keys.json` to a secure place separate from database backups. Alternatively, download a backup with **Include the vault key** from Settings.
3. Review the **Global policy**. Defaults: OS volume protected, approved methods XTS-AES 128/256, keys escrowed, TPM 2.0 ready, Secure Boot on, Defender real-time and Tamper Protection on, signatures at most 3 days old, all firewall profiles on with inbound blocked, remediation manual.
4. Grant permissions to help desk and security roles under **My Server → Plugins → Permissions**.
5. Open **Security**. Online Windows devices are collected within about five minutes and then every six hours by default. Select devices and choose **Bulk action → Escrow recovery keys** to escrow existing BitLocker keys right away.

## Daily use

- **Dashboard cards** filter the device list: non-compliant, unknown, stale, BitLocker off, real-time off, firewall gaps.
- **Device → Overview** lists every compliance check with its reason. Users who manage policies can add an exception with a reason and an optional expiry.
- **Offline devices** show their last-known state and its age. Safe operations can be queued (refresh, escrow, resume, signature update, scan, remove threats, AD backup); they run when the device reconnects, after the requester's rights are re-checked, and expire after seven days by default. Operations that change protection need the device online.
- **Bulk operations** run against at most 500 devices, eight at a time, with per-device progress. Disabling BitLocker, editing or deleting firewall rules, and per-volume BitLocker enable are never bulk operations. For bulk encryption, use **Enable BitLocker on the OS volume**.

## Help desk: a user is at the BitLocker recovery screen

1. Ask for the **Recovery key ID** (8 characters) shown on the screen.
2. **Security → Recovery keys**, search for the ID, and choose **Reveal**. Enter the reason, for example a ticket number.
3. Read the 48-digit key to the user.
4. Once the device is back online: **Device → BitLocker → Rotate recovery password**. The disclosed key is removed from the device and kept in escrow history.
5. Find out why recovery was triggered (firmware update, TPM or Secure Boot change, boot order). Before planned firmware work, use **Suspend** with a restart count.

This works for devices that are offline or already deleted from MeshCentral.

## Enabling BitLocker on unattended devices

1. Check the device's **BitLocker** tab. A volume that is not ready lists the reasons: TPM not ready, preboot policy, existing PIN protector, OS volume not protected yet.
2. Choose **Enable BitLocker**, type `ENABLE BITLOCKER`, and confirm.
3. Endpoint Security escrows a recovery password, reads it back, has the device confirm it, and runs `manage-bde -on` with TPM-only protection and the hardware test.
4. The device reports **restart required**. Encryption begins after the next restart, once the hardware test succeeds. If the test fails, Windows does not start encryption and the device boots normally.
5. Optional automatic remediation can do this for policy-violating devices. Turn on the Settings switch, set the policy's mode to Automatic and select the BitLocker action. The same preconditions apply.

## Firewall changes

- Each change is checked on the device, applied, and confirmed by a fresh agent connection to the server, then committed. Without a commit within the rollback window (Settings, default 180 seconds), the previous policy is restored by a SYSTEM scheduled task, even across an agent restart or reboot.
- When blocking outbound traffic by default, let Endpoint Security create the MeshAgent allow rule.
- If agents connect through an HTTP proxy, turn off the connectivity test in Settings. The fresh connection goes directly to the server and would fail, rolling every change back.

## Backup and restore

- Backups contain settings, policies, exceptions, recovery key records (encrypted), last-known states and, optionally, audit history. With **Include the vault key**, the key file is wrapped with your passphrase using scrypt and AES-256-GCM.
- Restore requires a full server administrator, the same MeshCentral domain, and typing `RESTORE ENDPOINT SECURITY`. Existing key records are never overwritten. The result reports any key records that cannot be decrypted with the current vault.
- Disaster recovery on a new server: restore MeshCentral and its database, install the plugin, then restore a backup that includes the vault key (with its passphrase). Alternatively, place `vault-keys.json` back in `meshcentral-data/endpointsecurity/` before the first start.

## Vault

- **Rotate vault key** (Settings, default domain) adds a new key and re-encrypts every record. Old keys stay in the file so older backups still decrypt.
- If the key file is missing while key records exist, the plugin does **not** create a new key. Escrow, reveal and the operations that depend on escrow are blocked, and the dashboard shows a banner. Restore the file and restart MeshCentral.
- `ENDPOINTSECURITY_VAULT_KEYFILE` overrides the key file location. All servers in a multi-server deployment must share the same file.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| "The device did not answer in time" right after installing or upgrading | MeshCentral was not restarted, or the agent has not reconnected since. Restart MeshCentral; agents pick up the new core on reconnect. |
| "Protocol version mismatch" | The agent is running an older plugin core. It updates on reconnect after a MeshCentral restart. |
| TPM or Secure Boot shows "unknown" with "Access denied" | The agent is not running as LocalSystem (console agent). Install the MeshAgent service. |
| "PowerShell runs in ConstrainedLanguage" | WDAC or AppLocker script enforcement applies to SYSTEM. Allow the agent's scripts in the WDAC policy, or manage these devices by other means. |
| Defender changes refused with "passive mode" | Another antivirus is primary. Configure that product, or remove it so Defender becomes active. |
| "managed by Group Policy / MDM" | Change the setting in that management system. Local changes would be overwritten. |
| Firewall change rolled back with "connectivity-lost" | The change blocked new connections to the server. Review the rule, or turn off the connectivity test if agents use a proxy. |
| BitLocker "not available" on Windows Server | Install the BitLocker feature (`Install-WindowsFeature BitLocker -IncludeAllSubFeature -IncludeManagementTools`) and restart. |
| Encryption does not start after enabling | The hardware test runs at the next restart. If it fails, Windows logs it (BitLocker-API event log) and leaves the volume decrypted. Check TPM health and Secure Boot. |

Run the collection locally on a device for diagnosis (elevated, from a clone of the repository):

```text
node scripts/dev-run-op.js collect
```
