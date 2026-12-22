# Operations guide

## First steps after installation

1. Restart MeshCentral so the agent module is added to the agent core.
2. Back up `meshcentral-data/endpointsecurity/vault-keys.json`, separately from database backups, or download a backup from Settings with **Include the vault key** selected.
3. Review the **Global policy**. Defaults: OS drive protected, XTS-AES 128 or 256, keys escrowed, TPM 2.0 ready, Secure Boot on, real-time protection and Tamper Protection on, signatures at most 3 days old, all firewall profiles on with inbound blocked, manual remediation.
4. Grant permissions to help desk and security roles under **My Server → Plugins → Permissions**.
5. Open **Security**. Online Windows devices report within about five minutes, then every six hours by default. To escrow existing BitLocker keys now, select devices and choose **Bulk action → Escrow recovery keys**.

## Daily use

- **Lists** show 25 rows at a time. Choose 10, 25, 50 or 100 per page. The search box, **Filters** and the boxes above the list can be combined.
- **Boxes above the device list** filter it: compliant, non-compliant, unknown, no recent data, BitLocker off, real-time off, firewall off.
- **Device → Overview** lists every compliance check and its result. Users who manage policies can add an exception with an optional expiry.
- **Offline devices** show their last known state and when it was collected. These operations can be queued: refresh, escrow, resume, signature update, scan, remove threats and AD backup. They run when the device reconnects, after the requester's rights are checked again, and expire after seven days by default. Other operations need the device online.
- **Bulk actions** are next to the page title. The checkbox in the table header selects the devices on the current page, and **Select all** adds the rest of the filtered list. Devices hidden by a filter are removed from the selection.
- Bulk actions run on up to 500 devices, eight at a time, with progress for each device. Disabling BitLocker, editing or deleting firewall rules, and enabling BitLocker on a single drive are not available as bulk actions. For bulk encryption, use **Enable BitLocker on the OS drive**.

## Help desk: a user is at the BitLocker recovery screen

1. Ask for the **Recovery key ID** (8 characters) shown on the screen.
2. Open **Security → Recovery keys**, search for the ID and select **Reveal**.
3. Read the 48-digit key to the user.
4. When the device is back online, select **BitLocker → Rotate recovery password** on the device. The used key is removed from the device and kept in escrow history.
5. Find the cause (firmware update, TPM or Secure Boot change, boot order). Before planned firmware work, use **Suspend** with a restart count.

This also works for devices that are offline or deleted from MeshCentral.

## Enabling BitLocker

1. Open the device's **BitLocker** tab. If a drive cannot be enabled, the tab lists why: TPM not ready, startup PIN required by Group Policy, existing PIN protector, or OS drive not protected yet.
2. Select **Enable BitLocker**, type `ENABLE BITLOCKER` and confirm.
3. A recovery password is escrowed and verified on the device, then `manage-bde -on` runs with TPM-only protection and the hardware test.
4. Encryption starts after the next restart, once the hardware test passes. If the test fails, Windows does not encrypt and the device starts normally.
5. Automatic remediation can do this for non-compliant devices. Allow it in Settings, set the policy mode to Automatic and select the BitLocker action. The same checks apply.

## Firewall changes

- Each change is checked on the device, applied, and then confirmed when the agent opens a new connection to the server. If that does not happen within the rollback timeout (Settings, 180 seconds by default), a SYSTEM scheduled task restores the previous policy, even after an agent restart or reboot.
- When blocking outbound traffic by default, select the option to add an allow rule for MeshAgent.
- If agents connect through an HTTP proxy, turn off the connection test in Settings. The test connects directly to the server, so it would fail and roll back every change.

## Backup and restore

- Backups contain settings, policies, exceptions, encrypted recovery key records, last known states and, optionally, the audit log. With **Include the vault key**, the key file is encrypted with your passphrase (scrypt and AES-256-GCM).
- Restore requires a full server administrator, the same MeshCentral domain, and typing `RESTORE ENDPOINT SECURITY`. Existing records are not overwritten. The result lists key records that cannot be decrypted with the current vault key.
- To recover on a new server, restore MeshCentral and its database, install the plugin, then restore a backup that includes the vault key. Or copy `vault-keys.json` into `meshcentral-data/endpointsecurity/` before the first start.

## Vault

- **Rotate vault key** (Settings, default domain) adds a new key and re-encrypts all records. Old keys stay in the file so older backups can still be restored.
- If the key file is missing while key records exist, no new key is created. Escrow, reveal and operations that need escrow are unavailable, and the dashboard shows a warning. Restore the file and restart MeshCentral.
- `ENDPOINTSECURITY_VAULT_KEYFILE` sets a different key file location. All servers in a multi-server setup must use the same file.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| "The device did not respond in time" after installing or upgrading | MeshCentral was not restarted, or the agent has not reconnected since. Restart MeshCentral; agents get the new core when they reconnect. |
| "Agent module version mismatch" | The agent has an older agent module. It updates when the agent reconnects after a MeshCentral restart. |
| TPM or Secure Boot shows "unknown" with "Access denied" | The agent is not running as LocalSystem. Install MeshAgent as a service. |
| "PowerShell is in ConstrainedLanguage mode" | WDAC or AppLocker script enforcement applies to SYSTEM. Allow the agent's scripts in the WDAC policy. |
| Defender changes refused in passive mode | Another antivirus is primary. Configure that product, or remove it so Defender becomes active. |
| "managed by Group Policy" or "managed by MDM" | Change the setting there. Local changes would be overwritten. |
| Firewall change rolled back: "The agent could not reconnect to the server" | The change blocked new connections to the server. Review the rule, or turn off the connection test if agents use a proxy. |
| BitLocker "not available" on Windows Server | Install the BitLocker feature (`Install-WindowsFeature BitLocker -IncludeAllSubFeature -IncludeManagementTools`) and restart. |
| Encryption does not start after enabling | The hardware test runs at the next restart. If it fails, Windows logs it in the BitLocker-API event log and leaves the drive decrypted. Check the TPM and Secure Boot. |

To diagnose a device, run the collection locally (elevated, from a clone of the repository):

```text
node scripts/dev-run-op.js collect
```
