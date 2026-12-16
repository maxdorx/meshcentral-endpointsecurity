# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's **Report a vulnerability** (Security → Advisories) on this repository rather than in a public issue. Include the affected version, the steps to reproduce, and the impact. You should receive an initial response within a week.

## Scope and threat model

Endpoint Security handles BitLocker recovery passwords and can change endpoint protection. The design assumes:

- **MeshCentral users are partially trusted.** Every request is authorized on the server with MeshCentral plugin permissions *and* device-group rights. Browser-supplied parameters are rebuilt from a whitelist, and confirmation requirements are enforced on the server.
- **Browser users can route plugin messages to agents** (`routeToNode`, which needs only remote-control or view-only desktop rights). The agent module ignores routed, tunnel and console invocations, and it executes only operations compiled into it.
- **The database may leak without the server's file system.** Recovery passwords are encrypted with AES-256-GCM under a key file stored outside the database, and each ciphertext is bound to its record.
- **A compromised agent can only report data for its own device.** Replies are matched to the authenticated agent connection and to a random request id.
- **A full MeshCentral server administrator, or anyone with file-system access to `meshcentral-data`, can read recovery keys.** That is inherent to server-side escrow. Protect the server and the vault key file accordingly.

Out of scope: MeshCentral's own storage of recovery passwords in device information (plaintext, MeshCentral 1.3+), and the security of the MeshCentral server itself.
