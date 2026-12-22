# Changelog

All notable changes to this project are documented here. The project follows [Semantic Versioning](https://semver.org/).

## 1.3.9 - 2026-12-23

- **Bulk action**, **Run on selected**, **Refresh** and **Export CSV** moved up next to the page title, so the toolbar fits on one line.
- The chosen bulk action stays selected when the list refreshes.
- The Security icon in the side menu was blank in the classic interface.
- README and operations guide: updated features and screenshots.

## 1.3.8 - 2026-12-23

- The device, recovery key and audit lists show 25 rows at a time, with **Previous**, **Next** and a choice of 10, 25, 50 or 100 per page.
- For bulk actions, the box in the header selects the devices on the page. **Select all** adds the rest of the filtered list, and the number of selected devices is shown.

## 1.3.7 - 2026-12-22

- The page no longer flashes white or redraws when you open it. It appears once, in the current theme, and opens faster because the theme files are not downloaded again each time.

## 1.3.6 - 2026-12-22

- The menu order no longer depends on which plugin loads first: My Devices, Security, Inventory, ScriptTask.

## 1.3.5 - 2026-12-22

- The BitLocker, TPM, Secure Boot, Defender, Firewall, Recovery keys and AD backup filters moved to a **Filters** dialog, so the toolbar fits on one line. Active filters are listed under the toolbar and can be removed one at a time.
- Columns in the device, recovery key and audit lists are as wide as their data.

## 1.3.4 - 2026-12-22

- The Security tab and dashboard no longer fail to load, with "Failed to lookup view" in the server log, when another plugin's page is requested at the same moment, for example when a device page opens with both the Security and Inventory tabs.

## 1.3.3 - 2026-12-21

- Endpoint Security lists only Windows devices. Dashboard totals, compliance filters and CSV exports use that Windows inventory.
- The Security tab appears only on Windows device pages. Endpoint Security skips non-Windows devices during refreshes and bulk operations.

## 1.3.2 - 2026-12-18

- The BitLocker tab separates the state of the device from Group Policy. Policy settings are listed under **Set by Group Policy**, and only when a policy sets them. **Startup PIN** says whether the drive needs one.
- **Windows RE** is now called **Windows recovery tools**. It says **Unknown** instead of **Disabled** when the status could not be read, for example on Windows in another language.

## 1.3.1 - 2026-12-18

- A pending TPM request that the device reports unreliably is no longer shown as **clear pending (key press)**. If BitLocker is already on, it is ignored and the TPM tab says so. If BitLocker is off, the device shows **request unverified** and BitLocker still cannot be turned on from the plugin. Requests that pass the check are shown as before.
- The policy editor greys out the remediation actions while **Mode** is Manual and says that they won't run. The ticks are kept for when Mode is set to Automatic.
- The remediation action **Escrow missing recovery keys** is now called **Save missing recovery keys to the vault**. It works as before.

## 1.3.0 - 2026-12-18

- New setting **Save recovery keys to Active Directory automatically**, off by default. After each collection, a domain-joined device whose Group Policy allows it ("Save BitLocker recovery information to AD DS") sends any recovery key that has not been saved yet. A saved key is not sent again; a new key, for example after a rotation, is. Without a reachable domain controller the device waits and is tried again at a later collection, at most once an hour. Other failures are tried again at most once a day.
- The BitLocker tab shows the Active Directory backup status, the device's Recovery keys tab shows when each key was saved, and the device list has an **AD backup** filter. "Saved" means that Windows on the device reported success; the server does not read Active Directory.
- **Back up to Active Directory** always sends the keys again. It now checks for a domain controller first and reports when Group Policy does not allow the backup.

## 1.2.0 - 2026-12-18

- Devices deleted from MeshCentral can be taken off the Security list: open the device and select **Remove from list** (full server administrators only). Its status, exceptions and queued operations are deleted. Recovery keys and audit entries are kept, and the keys can still be found under **Recovery keys**.

## 1.1.9 - 2026-12-18

- Revealing a recovery key now needs only the **View BitLocker recovery keys** permission on a device the user can access. It no longer needs full rights on the device group. The permission is still denied by default, reveals are still limited to 30 an hour and audited, and keys of deleted device groups stay limited to full server administrators. **Before upgrading, check who has this permission:** users who had it without full rights can now reveal keys.
- The **Reveal** button on a device is shown only to users who can use it.

## 1.1.8 - 2026-12-18

- On some devices Windows reports a TPM firmware request (clear, or enable and activate) that nobody made: asking whether an operation needs a key press is enough to make it show as pending, and it returns after being cancelled. The agent module now detects this. Such a request no longer shows a warning, counts as "restart pending" or blocks Enable BitLocker, and the TPM tab says that the request is false.
- Enable BitLocker withdraws a false request first and stops if it cannot. The TPM is never cleared. Requests still block, as before, on devices without this fault and on devices whose firmware would ask the user to press a key.

## 1.1.7 - 2026-12-17

- The agent module reads the TPM operation that Windows has queued for the firmware (physical presence request), read-only. A device with a pending **TPM clear** shows a note on its page: when it happens, whether the user will be asked to press a key, what clearing erases, and the options (clear with the user present, leave it, update firmware). The TPM tab shows the request, and the TPM badge says "clear pending (key press)".
- New TPM filter options: **Clear pending, user key press**, **Clear pending, no key press** and **Other firmware request pending**.
- Enable BitLocker gives the pending clear as the reason it is blocked.
- Classic UI, dark theme: warning notes had light text on MeshCentral's salmon warning box and were unreadable; their text is now dark.

## 1.1.6 - 2026-12-17

- A TPM waiting for a restart now blocks Enable BitLocker in the page, with the reason, as it already did on the device. Such devices are no longer listed under "Off, ready to enable" or "TPM 2.0, ready", have their own TPM filter option **Restart pending**, and show "restart pending" on the TPM badge.

## 1.1.5 - 2026-12-17

- Live updates: an open Security page shows **Refreshing…** while a device is being collected and updates itself when it finishes (at most every 15 seconds, only while the page is visible). The server sends only the device ID to open pages; no events are logged.
- Devices in **Restart required**, **Encrypting** or **Decrypting** are refreshed every 15 minutes while online (at most 20 per 5-minute sweep, through the same concurrency limit), so a restart or the end of encryption shows up without a manual refresh. Other devices keep the normal interval.
- A device is never queued for a scheduled refresh twice.
- Drive states and summaries are recomputed from stored data when read, and stored results are re-evaluated once at startup, so an upgrade applies immediately to data collected earlier.

## 1.1.4 - 2026-12-17

- A drive where BitLocker is set up and waiting for the hardware-test restart now shows **Restart required** instead of Unprotected, with an explanation on the BitLocker tab. A failed hardware test shows **Hardware test failed** with the Windows error code, and Enable BitLocker is offered again. Both are BitLocker filter options. The agent module now reports the hardware-test status; data collected earlier is recognized by its TPM protector.
- The device list has a **Refresh** button that reloads it from the server.
- The drive badge shows a percentage only while encrypting or decrypting.

## 1.1.3 - 2026-12-17

- The Security page fills the window down to the bottom edge. MeshCentral resizes the plugin frame after the page opens (for example when the footer is turned off), and the page now fits itself again whenever that happens.

## 1.1.2 - 2026-12-17

- More device list filters: BitLocker (including "Off, ready to enable"), TPM, Secure Boot (on, off in UEFI, legacy BIOS), Defender, Firewall and recovery key escrow. They combine with each other, the summary cards, the agent state and the device group. A count shows how many devices are listed, and **Clear filters** resets them.
- Bulk actions apply only to listed devices: changing a filter removes hidden devices from the selection.

## 1.1.1 - 2026-12-17

- Filter the device list by agent state (online or offline). The filter combines with the summary cards and the device group, and selecting all picks only the listed devices.
- Make MeshCentral's Plugin Permissions dialog (My Server > Plugins) readable in night mode. MeshCentral 1.3.2 draws it with fixed light colours; the plugin maps them to the theme's colours.

## 1.1.0 - 2026-12-17

- No reason fields anywhere: revealing a recovery key, adding an exception and confirming an operation no longer ask for one. The automatic audit log records who, what, when, device and outcome.
- New setting **Audit logging**, on by default. Audit retention is now 1 to 365 days (default 365); lowering it deletes older entries immediately. Turning it off stops the plugin audit log and the mirrored device events; turning it off or on is always recorded.
- Exempt checks show who added the exception and when it expires.
- All interface text, error messages and documentation rewritten in plain, standard terms. BitLocker volumes are now called drives, as in Windows. Audit entries show operation names instead of identifiers.
- Audit details are plain text ("Drive: C:, Scan: Quick scan") instead of raw parameters, also for older entries. A settings change lists only the settings that changed.
- Follow MeshCentral's own look: the page uses MeshCentral's stylesheets, so headings, buttons, tables, dialogs and fonts match the classic or modern UI, the selected theme and night mode, including live theme changes.
- Show a single **Security** heading in place of "My Server Plugins - Security", without the back button. The Security sections and device tabs appear in a MeshCentral sub-menu row; the Reload button is removed.
- Reopen Security after sign-in when it was the last plugin page open, and open My Devices if the plugin page would otherwise be blank.
- Recovery key status and source, TPM version and Secure Boot update flags use readable labels.

## 1.0.0 - 2026-12-16

First release. Requires MeshCentral 1.3.2 or newer.

- **BitLocker:** status, protectors and readiness. Enable (TPM-only, hardware test always on, preboot-policy and TPM guards), activation of volumes left waiting for activation by automatic device encryption, disable, suspend with a restart count, resume, recovery password rotation, data-volume auto-unlock, and Active Directory backup.
- **Recovery key escrow:** AES-256-GCM vault with a key file outside the database. Read-back and on-device verification before risky operations. History kept across rotation and device deletion. Dedicated reveal permission, rate limit and audit. Key ID search. Import of MeshCentral's own collected keys.
- **TPM and Secure Boot:** readiness, version and lockout. Secure Boot state and 2023 certificate rollout status. TPM preparation and auto-provisioning.
- **Microsoft Defender:** status, signatures, threat history, scans, signature updates, preferences, exclusions and ASR rules, respecting passive mode, Tamper Protection and Group Policy/MDM ownership.
- **Windows Firewall:** profiles and local rules, with MeshAgent-lockout detection, Group Policy awareness, fresh-connection confirmation and automatic rollback through a SYSTEM scheduled task.
- **Fleet management:** dashboard, device Security tab, global and device-group policies, device exceptions, compliance evaluation, bulk operations, offline queue, opt-in automatic remediation, audit log mirrored to MeshCentral device events, CSV reports, and backup and restore with an optional passphrase-wrapped vault key.
- **Interface:** follows MeshCentral's classic and modern UI in light and dark mode.
- Verified against a real MeshAgent on Windows 11 24H2 with TPM 2.0 and Secure Boot; see "Tested with" in the README.
