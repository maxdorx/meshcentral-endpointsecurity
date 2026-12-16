## What and why

## Checklist

- [ ] `npm run check` passes (and `npm run check:powershell` on Windows if agent scripts changed)
- [ ] Agent changes were made in `agent/` and `npm run build` regenerated `modules_meshcore/endpointsecurity.js`
- [ ] New device operations re-check their preconditions on the device and cannot lock out MeshAgent or leave a device waiting at boot
- [ ] `CHANGELOG.md` updated
- [ ] Tested on a real Windows device through MeshAgent (describe below), or explain why not

## Testing
