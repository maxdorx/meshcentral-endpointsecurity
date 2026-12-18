# Architecture and design decisions

This document records what was researched and why the plugin is built the way it is. Each section notes where a decision departs from the original brief.

## Components

```text
Browser (iframe, views/endpointsecurity.handlebars)
   │  meshserver.send({action:'plugin', plugin:'endpointsecurity', pluginaction, requestId})
   ▼
endpointsecurity.js ── serveraction ─► lib/service.js
                                         ├─ authorization (plugin permissions + MeshCentral rights)
                                         ├─ orchestration of safeguarded flows
                                         ├─ lib/keys.js + lib/vault.js (escrow)
                                         ├─ lib/policy.js (policies, compliance, remediation plan)
                                         ├─ lib/operations.js (catalog, validation, confirmation)
                                         ├─ scheduler, offline queue, audit, reports, backup
                                         └─ lib/agentbridge.js
                                               │  wsagents[nodeid].send({pluginaction:'run', rid, op, params})
                                               ▼
                          MeshAgent core ─► modules_meshcore/endpointsecurity.js
                                               └─ fixed PowerShell scripts (agent/ps) → JSON result
```

The plugin is standalone. It depends on nothing beyond Node.js built-ins and MeshCentral itself, and it does not modify MeshCentral files.

## MeshCentral findings (1.3.2 source)

- **Plugin loading.** `pluginHandler.js` requires `<shortName>/<shortName>.js` and calls `exports[shortName](pluginHandler)`. `handleAdminReq` requires an alphanumeric `pin`, so the short name is `endpointsecurity` while the package name is `meshcentral-endpointsecurity`.
- **Browser exports** are serialized with `Function.prototype.toString` into the web UI's `pluginHandler`. The browser-side functions are therefore self-contained, and a test enforces that.
- **Permissions.** `registerPermissions` and `getAccessPermissions` provide per-user and per-group permissions with device-group and device overrides. They do not replace device rights: a site administrator does not automatically see every device group (that only happens with `managealldevicegroups`). The plugin therefore always uses `GetNodeRights` and `GetMeshRights` for device scope, including for administrators. On older MeshCentral versions without plugin permissions, only full administrators get plugin permissions.
- **Agent messaging.** Agent `plugin` messages reach `serveraction(command, agentConnection)`, where the connection has `dbNodeKey` and no `user`. The bridge accepts a reply only if `dbNodeKey` matches the node the request went to, and only for a pending random 128-bit request id.
- **Agent modules.** Files in `modules_meshcore/` are merged into the agent core when MeshCentral builds cores at startup (`addMeshCoreModules`). They are not rebuilt when a plugin is installed, hence the documented restart. meshcore calls `require(plugin).consoleaction(...)`, so the module file must be named after the short name, and it ships to all cores, Linux included, where it answers `unsupported-platform`.
- **Untrusted paths into the agent module.** meshcore can invoke `consoleaction` from four places. First, the server control channel. Second, a **browser user** sending `{action:'plugin', routeToNode:true}`: `meshuser.js` forwards this to the agent for anyone with remote-control *or view-only desktop* rights, after adding `userid`, `sessionid` and `rights`. Third, a relay tunnel, where the parent is the tunnel. Fourth, the agent console. The module accepts only the first. It rejects anything carrying `userid`/`sessionid`/`rights`, any parent without `SendCommand`, and console argument arrays. On top of that, every operation is a fixed script compiled into the module, so the server sends only an operation name and validated parameters, never code.
- **Built-in `runcommands`** was rejected as the transport. It allows one command per agent (`mesh.cmdchild`, which reports "already busy" and so conflicts with administrators' own Run Commands), replies into a user session rather than to the plugin, and offers no result structure.
- **Agent connection hooks** (`hook_agentCoreIsStable`) are deliberately not used. The Inventory plugin's 1.4.5 release removed agent-connect work after it destabilized servers. Refresh is driven by a scheduler that starts from the in-memory `wsagents` list every five minutes and limits concurrency.
- **Database.** Using MeshCentral's own `db.Get/Set/Remove/GetAllTypeNoTypeField` supports every backend. Documents carry `type` and `domain` because the SQL backends index on them. `GetAllTypeNoTypeField` strips `type`, so the store restores it before any write-back.
- **MeshCentral deletes documents by `meshid`.** At *every* startup, `db.cleanup()` removes all documents whose top-level `meshid` is not an existing device group. On NeDB and MongoDB the query is `{meshid: {$exists: true, $nin: meshlist}}`, which also matches `meshid: null`. On the SQL backends it deletes rows whose `extra` column (filled by `Set()` from `meshid`, else `email`, else `nodeid`) starts with `mesh/`. Deleting a device group (`RemoveMeshDocuments`) removes documents with that `meshid` too. The first integration run on a real 1.3.2 server lost the global policy and audit entries this way, and recovery keys of deleted groups would have followed. The store therefore persists plugin documents with `esMeshId`, `esNodeId` and `esEmail` instead, and maps them back on read. A regression test replays MeshCentral's deletion rules. Other plugins that store `meshid` on their own documents are exposed to the same cleanup.
- **Event log.** Audit entries for devices are also dispatched as MeshCentral node events, so they appear in each device's event history.

### Native BitLocker escrow in MeshCentral

MeshCentral 1.3 collects recovery passwords in agent sysinfo (`win-volumes.js` reads them via `manage-bde`/WMI). It stores them **in plaintext** in the `si<nodeid>` document under `hardware.windows.bitlocker`, keyed by protector ID, with optional carry-forward (`bitlockerKeyRetentionDays`). It shows them to users with full device-group rights. The document is deleted when the device is removed (`db.Remove('si' + node._id)`). No access is audited, only recovery-password protectors are collected, and nothing verifies a key before a risky change.

**Decision:** reuse it only as an *import source*, so keys for devices that never come online again are still captured. Imported keys are marked `source: meshcentral` and are not claimed to be device-verified. The plugin's own vault provides encryption at rest, retention beyond device deletion, history, dedicated permissions, audit and verification. Endpoint Security cannot change MeshCentral's own plaintext storage; the README states this.

## Windows findings

### Running PowerShell from the agent

- Scripts run with Windows PowerShell 5.1 as LocalSystem.
- The first prototype used `powershell -EncodedCommand`. While testing on a real Windows 11 device, Defender's history on that machine showed a **`Trojan:Win32/Ceprolad.A`** detection triggered by `powershell.exe -NoProfile -NonInteractive -EncodedCommand …`, exactly that command-line shape. The module now uses MeshAgent's own pattern, `powershell -Command -`, with a single bootstrap line on stdin. The bootstrap loads the fixed script text from a file in the agent folder (`<MeshAgent>\endpointsecurity\`, admin-writable only) and runs it with `[ScriptBlock]::Create`. Execution policy does not apply to stdin commands or text script blocks, so AllSigned policies do not break it. AMSI still scans the plain text.
- Output is one JSON document between markers, with all non-ASCII characters escaped. This survives OEM console code pages, which corrupted non-English names in testing.
- Each script section is isolated, so an inaccessible TPM namespace does not hide Defender data. An inaccessible TPM is reported as *unknown*, never as *absent*.
- PowerShell's `$(...)` unrolls one-element arrays. The server normalizer therefore accepts scalars or arrays for list fields.

### BitLocker

- WMI `Win32_EncryptableVolume` (namespace `root\cimv2\Security\MicrosoftVolumeEncryption`) is used for status and protector reads, because it works without the BitLocker PowerShell module. `manage-bde` is used for enabling, disabling, suspending and resuming, because it is present wherever BitLocker is and runs the **hardware test** by default.
- Microsoft documents that skipping the hardware test (`-SkipHardwareTest`) starts encryption immediately, without the restart that proves the protectors work. The plugin never skips it.
- `Enable-BitLocker` parameter sets are mutually exclusive: TPM, recovery password, TPM+PIN and so on. Microsoft's guidance is to add a recovery password with `Add-BitLockerKeyProtector`, save it, then enable. The plugin follows that order: add or verify a recovery password, escrow it, verify it on the device, then enable with TPM-only.
- Group Policy (`HKLM\SOFTWARE\Policies\Microsoft\FVE`): with `UseAdvancedStartup=1`, `UseTPM=0` or `UseTPMPIN|UseTPMKey|UseTPMKeyPIN=1` means TPM-only is not allowed, and a person must enter a PIN or key at boot. That is a hard stop for unattended devices. `EncryptionMethodWithXtsOs`/`Fdv` override the requested method.
- `Suspend-BitLocker -RebootCount` accepts 0 to 15, where 0 means until resumed. The plugin uses `manage-bde -protectors -disable -rebootcount` and requires an explicit flag for 0.
- Recovery passwords are 48 digits in 8 groups of 6. Each group is divisible by 11 and below 720896. Values are validated before escrow.
- Windows Home has no BitLocker management (Device Encryption only). Windows Server needs the BitLocker feature. Both surface as "BitLocker is not available" in the snapshot.

### TPM and Secure Boot

- `Get-Tpm` and `Win32_Tpm` (`root\cimv2\Security\MicrosoftTpm`) provide readiness, version and lockout state. `Initialize-Tpm -AllowClear:$false -AllowPhysicalPresence:$false` and `Enable-TpmAutoProvisioning` are the safe operations. `Clear-Tpm` is excluded on purpose. On some devices `GetPhysicalPresenceConfirmationStatus` makes the operation it asks about appear as the pending request; the agent detects this by asking about a second operation, restores the value, and Enable BitLocker withdraws such a false request (`SetPhysicalPresenceRequest 0`).
- `Confirm-SecureBootUEFI` throws on legacy BIOS. Firmware type comes from `PEFirmwareType` with a fallback to `$env:firmware_type`, because `PEFirmwareType` was absent on the Windows 11 26H2 test device.
- Secure Boot certificates: Microsoft's 2011 CAs expired in 2026. Status comes from `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing\UEFICA2023Status` (`NotStarted`, `InProgress`, `Updated`) and `UEFICA2023Error`. As a fallback, the plugin also checks whether the DB contains "Windows UEFI CA 2023". Microsoft notes that `WindowsUEFICA2023Capable` is informational only, so it is not used. Deployment is left to Windows servicing; the plugin reports it and offers a policy check.

### Microsoft Defender

- `Get-MpComputerStatus` reports `AMRunningMode` (`Normal`, `Passive`, `EDR Block Mode`). In passive mode Microsoft documents that ASR rules are not enforced, scheduled scans are ignored and remediation is not performed. Configuration changes are therefore refused unless the mode is `Normal`, while signature updates and on-demand scans stay available.
- Tamper Protection (`IsTamperProtected`) makes Windows discard changes that weaken protected settings. The device refuses those up front instead of reporting false success, and every change is read back.
- Policy ownership is detected from `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\…` (Group Policy) and `HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\Defender` (MDM). Exclusions under policy with `DisableLocalAdminMerge=1`, and exclusions protected by Tamper Protection (`TPExclusions=1`), are refused.
- The ASR rule catalog (19 rules) and the two rules without Warn support come from Microsoft's ASR rules reference (updated 2026-12-14).
- Scans run detached via `MpCmdRun.exe` so long scans do not hold an agent process. Results appear on the next refresh.
- `root\SecurityCenter2` identifies third-party antivirus and firewall products on client SKUs. A policy can accept third-party antivirus as compliant.

### Windows Firewall

- Effective state comes from `-PolicyStore ActiveStore`, Group Policy values from `RSOP`, and local values from `PersistentStore`. Only rules whose `PolicyStoreSourceType` is `Local` can be edited.
- Filter objects are fetched once with `-All` and joined by `InstanceID`. Listing 671 rules took about 5 seconds on the test device, instead of minutes with per-rule lookups.
- Block rules always override allow rules, so lockout detection analyses outbound block rules against MeshAgent's program, service, TCP port and resolved server addresses. Unknowns count as matching when detecting blocks (conservative) but not when proving that an allow rule covers the agent (strict).
- Windows Firewall is stateful, and established connections survive new rules, so a reply over the existing control channel proves nothing. The agent process opens a new TCP connection to the server before the server commits. Environments where agents reach the server only through a proxy can turn this test off in Settings; they then rely on the rollback window and server commit alone.
- Rollback uses `netsh advfirewall export` and `import` (the complete policy) and a one-time SYSTEM scheduled task (`\EndpointSecurity\FirewallRollback-<token>`) that survives agent restarts and reboots (`StartWhenAvailable`). The task runs only `netsh`, `cmd /c del` and `schtasks /Delete`, never PowerShell: a SYSTEM task running encoded PowerShell is the shape Defender flagged, and a blocked rollback would fail when it matters. The agent also keeps an in-process timer.
- Store-app rules (`…-Out-Allow-AllCapabilities`) list *any* program, port and address, but apply only to one app package and sometimes one user (`Package` on the application filter, `Owner` on the rule). A real Windows 11 install has dozens. They are ignored by lockout analysis; counting them as "allows MeshAgent" let a default-outbound-block through in testing (the connectivity test caught it and rolled back).

## Findings from testing on a real agent

Verified on 2026-12-16 with MeshCentral 1.3.2 and a Windows 11 Enterprise 24H2 VM (UEFI Secure Boot, software TPM 2.0) running a real MeshAgent:

- **Duktape collects unreferenced timers and objects.** A `setTimeout` created inside a child process `exit` handler never fired, and once the child object was collected the safety timeout went with it, so every operation hung. Unit tests on Node.js cannot show this. The agent module now holds every timer, child process and socket in a module-level registry until it completes.
- **Automatic device encryption leaves volumes "waiting for activation":** fully encrypted, protection off, no key protectors (a clear key). This is not "suspended": `Resume` cannot work without a protector. The plugin reports it as its own state, and *Enable* activates it: escrow and verify a recovery password, add the TPM protector, `manage-bde -protectors -enable`. Nothing is re-encrypted, and the VM restarted unattended afterwards.
- **`Update-MpSignature` can fail with an RPC error** while Defender restarts itself during an update, and `AMRunningMode` reads `Not running` for that window. Signature updates fall back to `MpCmdRun -SignatureUpdate`, and configuration changes in that window are refused as "temporarily unavailable", not as passive mode.

## Data model

| Type | Id | Content |
|---|---|---|
| `esstate` | `esstate/<domain>/<node>` | Last snapshot, summary, compliance, last error, remediation timestamps |
| `eskey` | `eskey/<domain>/<sha256(node, protector)>` | Encrypted recovery password, fingerprint (HMAC), volume, status, verification times, history |
| `espolicy` | `espolicy/<domain>/global` or `…/mesh-<id>` | Validated policy |
| `esexception` | `esexception/<domain>/<node>` | Exempted checks with author and expiry |
| `esaudit` | `esaudit/<domain>/<time>-<rand>` | Who, what, outcome, device, details |
| `essettings` | `essettings/<domain>` | Domain settings |
| `esqueue` | `esqueue/<domain>/<time>-<rand>` | Queued safe operations for offline devices |

The vault key file is global, while records are domain-scoped. Vault rotation is therefore offered only in the default domain.

## Extensibility

Patch management and CVE scanning can be added as new areas without changing existing contracts:

- a new script family in `agent/ps`, with operations added to the agent `OPS` whitelist and to `lib/operations.js`;
- a new snapshot section, with normalizer and summary entries;
- new check identifiers in `lib/constants.js` and evaluation in `lib/policy.js`.

The protocol carries a version (`pv`), so incompatible agent changes are detected instead of misinterpreted. Linux and macOS support would add platform-specific script families behind the same operation names.

## Sources

- Microsoft Learn: [Enable-BitLocker](https://learn.microsoft.com/powershell/module/bitlocker/enable-bitlocker), [Suspend-BitLocker](https://learn.microsoft.com/powershell/module/bitlocker/suspend-bitlocker), [BitLocker operations guide](https://learn.microsoft.com/windows/security/operating-system-security/data-protection/bitlocker/operations-guide)
- Microsoft Learn: [ASR rules reference](https://learn.microsoft.com/defender-endpoint/attack-surface-reduction-rules-reference), [Defender Antivirus compatibility and passive mode](https://learn.microsoft.com/defender-endpoint/microsoft-defender-antivirus-compatibility), [Tamper protection troubleshooting](https://learn.microsoft.com/defender-endpoint/troubleshoot-problems-with-tamper-protection)
- Microsoft Support: [Registry key updates for Secure Boot (KB5068202)](https://support.microsoft.com/help/5068202), [Secure Boot troubleshooting guide (KB5085046)](https://support.microsoft.com/help/5085046)
- MeshCentral 1.3.2 source: `pluginHandler.js`, `meshagent.js`, `meshuser.js`, `agents/meshcore.js`, `agents/modules_meshcore/win-volumes.js`, `migrate-volume-info.js`
