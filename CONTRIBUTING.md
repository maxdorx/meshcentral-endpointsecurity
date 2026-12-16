# Contributing

Thank you for helping. Endpoint Security changes encryption, antivirus and firewall settings on devices that often have nobody in front of them, so a few rules matter more than usual.

## Ground rules

- **Never leave a device unreachable or waiting at boot.** Every mutating operation re-validates its preconditions on the device, even when the server already checked them. BitLocker on the operating system volume stays TPM-only, with the hardware test. Firewall changes keep the lockout analysis, the fresh-connection commit and the scheduled rollback.
- **Escrow before risk.** Anything that could make a device need its recovery password must first escrow and device-verify one.
- **The agent runs fixed code only.** The server sends an operation name and validated parameters, never script text. New operations go into the agent whitelist (`OPS` in `agent/endpointsecurity.template.js`) and the server catalog (`lib/operations.js`).
- **MeshAgent runs Duktape, not Node.js.** The agent module must be ES5 and ASCII (a test enforces both), and every timer, child process and socket must be held in the module's registry (`keep`/`later`) until it completes, or Duktape may collect it and its callback never runs.
- **No encoded PowerShell.** Scripts run through `powershell -Command -` with the bootstrap on stdin. `-EncodedCommand`, in particular from services or scheduled tasks, is flagged by Microsoft Defender.
- **Do not name document fields `meshid`, `nodeid` or `email`.** MeshCentral deletes documents by these fields during cleanup; `lib/store.js` renames them.

## Development

```text
npm ci
npm run check               # agent module up to date + all tests
npm run check:powershell    # parse agent scripts with Windows PowerShell 5.1 (Windows)
npm run build               # regenerate modules_meshcore/endpointsecurity.js
```

- Edit `agent/endpointsecurity.template.js` and `agent/ps/*.ps1`, then run `npm run build`. Do not edit `modules_meshcore/endpointsecurity.js` by hand.
- `node scripts/dev-run-op.js collect` runs the read-only collection on the local Windows machine (run it elevated for BitLocker and TPM data). Mutating operations require `--allow-mutation`; use a disposable VM.
- Unit tests cannot show agent-runtime behaviour. Test changes to the agent module through a real MeshAgent on a disposable Windows VM with a TPM before release.
- Text files use LF line endings (`.gitattributes` enforces it), so release ZIPs are reproducible on any platform.

## Release procedure

Releases are installed and upgraded by MeshCentral from the `endpointsecurity-current` branch: `config.json`, `CHANGELOG.md` and `release-assets/MeshCentral-EndpointSecurity.zip` are all read from there. `main` may contain unreleased work. A release only becomes visible to MeshCentral servers when `endpointsecurity-current` moves.

1. Set the new version in `config.json` and `package.json`, and add a dated section to `CHANGELOG.md`.
2. On Windows: `npm run build`, `npm run check`, `npm run check:powershell`, then `npm run package`. This writes `release-assets/MeshCentral-EndpointSecurity.zip`. The tests fail if the committed ZIP does not match the sources.
3. Install the ZIP on a test MeshCentral server, restart it, and exercise the changed areas on a real Windows agent.
4. Commit as `Release vX.Y.Z`, create the annotated tag `vX.Y.Z`, and push `main` and the tag.
5. Wait for CI to pass on that commit.
6. Publish: fast-forward the release branch to the tag with `git push origin "vX.Y.Z^{commit}:refs/heads/endpointsecurity-current"` (keep the quotes: cmd.exe otherwise drops the `^`).
7. Create a GitHub release for the tag with the changelog section and the ZIP attached.

Never rename the ZIP or move the manifest URLs: MeshCentral keeps the download address recorded at installation and reuses it for every upgrade. A test pins them.

## Reporting issues

Use the issue templates. Report security vulnerabilities privately, as described in [SECURITY.md](SECURITY.md). Do not post recovery passwords, server addresses or other private data.
