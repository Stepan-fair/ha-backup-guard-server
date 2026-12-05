# Security boundaries and release requirements

This document describes the native 0.3 Client/Server development branch.
It is **not yet release approval**; see [evidence and open gates](docs/security/native-audit.md).
The published 0.2 architecture has [separate historical documentation](https://github.com/Stepan-fair/ha-backup-guard/blob/v0.2.0/SECURITY.md).
No software can guarantee absence of compromise, interception or data loss.

## Client

Client needs Supervisor `backup` and HA Core API permissions. Core API access is
administrative: the controller and its installation must be trusted. `/backup`
is read-only and never exposed to the transport engine. Downloads use the fixed
Supervisor endpoint and its token, exact authenticated ranges and pinned original
file generations. There is no second full archive queue on the source SSD.

HA encrypts components before sending. Server receives no recovery key or HA token.
Outer archive metadata (title, component names, dates) is not encrypted by HA.
Emergency kits belong on independent protected storage and must not enter issues,
logs, invitations or this repository. A key fingerprint is not the key.

## Server

Only a registered, writable local ext4 share with the selected UUID is accepted.
Kernel mount identity, device, inode and udev UUID are checked; a missing HDD must
not fall back to the system SSD. Server does not format or mount devices itself.
The vault is in the external share, outside app `/data`, with controller-only access.
Archive integrity is established by complete independent readback, not file size
or transport success. Paths, hardlinks, symlinks, archive members and stale file
generations are validated without extracting arbitrary TAR content.

The HA share mapping exposes the whole share to the container; it is not a
per-subdirectory OS sandbox. The controller accesses only its selected namespace.
A compromised controller has wider potential access than the confined engine.
No claim of protection against a compromised host/root administrator is made.
Use a dedicated HA host if this trust boundary is unacceptable.

Each client has a separate signed identity, namespace and quota. Global budget,
reservations and real free space bound admission; full disks stop jobs and do not
authorize reducing history. Durable chunk acknowledgements follow data fsync.
Completed archives use independent inodes outside staging. Incoming deletion
cannot directly remove retained history. Server uninstall/restore behaviour must
be proven with disposable sentinel data before release.

## Transport and administration

The pinned-source Syncthing build, with the published fixed-slot input guard,
runs under a separate UID in a bounded RAM
chroot, without `/proc`, HA token, controller keys or archive directories.
Its GUI is private; discovery, relays, UPnP, telemetry and automatic upgrades are off.
Controllers use independent Ed25519 signatures, pair bindings, monotonic sequences,
expiring leases, challenges and fresh deletion confirmations. An engine key alone
cannot forge controller authorization. Conflicting live source clones block the pair.

Both apps bootstrap as root in their own container. WireGuard needs `NET_ADMIN`
only during bootstrap. The controller permanently drops all capabilities before
starting workers; the engine also has no capabilities and uses `no_new_privs`.
There is no host network, host PID namespace, Docker API, SSH or privileged container.
The shared host kernel remains part of the trust boundary.

Direct mode publishes only certificate-pinned Syncthing TLS. WireGuard mode
publishes only its UDP endpoint and restricts decrypted traffic to the transfer
service; client-to-client forwarding, HA management and LAN forwarding are blocked.
There is no automatic fallback between modes. Public listeners can be scanned;
identity checking does not prevent bandwidth exhaustion or kernel vulnerabilities.

Administration is through Supervisor Ingress only. Both the actual Supervisor TCP
peer and its authenticated `system-admin` identity are required; forwarded headers
alone grant nothing. Mutating requests use user-bound expiring CSRF tokens, strict
JSON and bounded workers/body sizes. Downloads require that same authenticated user,
short-lived tickets and fresh archive/volume checks. Responses contain no private
state dumps or exception details. Download interruptions never append an error page
to archive bytes. Repeated slow requests from a compromised HA administrator can
still consume the bounded service capacity.

## Deletion, recovery and availability

Source deletion starts disabled. It additionally requires a recorded real isolated
restore with the current key and matching scope, fresh local/server readbacks,
current HA policy, generation evidence and a fresh final challenge. The attestation
is the administrator's assertion of a test; the app cannot prove the human actually
performed it. Hash or decryption success alone never enables deletion.

Private identities, pairing state and deletion approvals are excluded from app
backups. Restored/reinstalled clients require new pairing. Existing archives remain
separate; they must not be silently adopted as new-system history. Keep prior keys
for archives made with them. A lost creation response blocks another blind creation.

Space pressure, broken signatures, changed disks/keys, ambiguous state and unavailable
dependencies stop relevant operations. This prioritizes preserving data over always
finishing a job. Confirm notifications and periodically perform independent restores.

## Publication

Require separate Client, Server and interaction review, public code/history/artifact
privacy scans, Linux behaviour tests, real interrupted transfers, HAOS lifecycle and
genuine encrypted restore tests. The final image needs fresh OS/Python/embedded-engine
vulnerability scans, secret scan, SBOM, licences and corresponding source compliance.
Any advisory exception must identify the exact binary and evidence, not suppress a
whole package. Do not tag/publish a stable image while a required gate is unresolved.

Public publisher attribution remains in repository/image URLs and copyright.
Installation names, private addresses, tokens, emergency kits, databases and real
backups must never be published. Private audit inputs and working directories are
not build context. Report security issues privately through GitHub security reporting
when available; otherwise request private contact without posting secrets or exploit data.
