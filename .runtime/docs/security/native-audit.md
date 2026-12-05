# Native Client / Server security review

Status: pre-release review, not release approval. Native runtime, pairing,
Ingress, downloads and both app packages are implemented. The final HAOS lifecycle,
genuine restore gates remain open. Final image and source supply-chain checks are recorded below. Component/container evidence
does not establish the safety of an installed HAOS application. Published v0.2
uses a separate architecture.

## Client

Reviewed boundaries: read-only local backup mapping, original-inode generation
checks, authenticated fixed-host Supervisor downloads, exact HTTP206 ranges,
bounded range cache, encrypted HA component framing, no second full SSD staging
copy, and separation of the transport process from the HA token and recovery key.

Fixed: a failed range fetch previously moved the cache address before replacing
its contents. A retry could return bytes from a previous range. The final archive
hash would reject those bytes, but transmission could repeatedly fail. A regression
test reproduces the failure and verifies atomic cache replacement.

The native sender pump now uses fixed slots and checks its lease again after
potentially long source reads. An expired or replaced grant cannot publish the
next chunk. An unrelated or stale acknowledgement cannot advance the sender.
Controller permissions are revoked even when the engine's pause API fails.

Implemented: current-job instance enrollment, configurable schedule/local count,
emergency-kit acknowledgement, pause/resume and restore-attestation UI. A lost
HTTP pairing response can be retrieved again without changing identity. Ordinary
status never includes that response. Pending: live app-origin range support and
HA backup exclusion/restore behaviour of the final package.
No deletion permission is inferred from a successful transport or a hash alone.

## Server

Reviewed boundaries: registered ext4 share selection, UUID/udev/kernel mount
identity, rejection of the system filesystem, descriptor-pinned assembly,
exclusive writer locking, data fsync before receipt journal fsync, duplicate
readback, incomplete-tail recovery, independent whole-file hash, no-overwrite
publication, and separate archive ownership outside the transport jail.

Linux tests cover missing/replaced directories, conflicting writers, corrupt
chunks, unexpected hardlinks, final symlinks and changed record/chunk policies.
These are component tests. Actual native HAOS mount disappearance, restart,
restore and uninstall with a disposable sentinel archive remain mandatory.

Native archive directories now require controller-only access on every store
check. This intentionally rejects the legacy group-writable staging layout;
it does not silently change existing permissions. Staging retirement requires
fresh independent archive readback and fresh authorization at every unlink.
It removes the final staging name, partial witness and digest journal in that
order. Tests cover interruption after removal, expired authority, a replaced
file and missing/corrupt independent storage. Archive pins and history remain.

Implemented: eight-client limit, bounded one-MiB slots, FIFO limit of two expensive
disk operations, per-client quota and global reservations, independent scope
retention, revocation and administrative UI. Two real native runtime clients have
completed concurrently in each network mode, including one client's disconnect.
Eight clients have also completed together over embedded WireGuard, with one
network interruption and independent readback. A separate already-paired hostile
client offered a five-MiB slot: it was rejected before payload allocation while
the legitimate client completed. These are bounded synthetic fixtures, not a
proof against every denial-of-service workload.
A compromised privileged host can erase storage; the container is not protection
against the host administrator. One physical disk is not an independent backup.

## Client–Server interaction

Transport uses pinned Syncthing sources with the published fixed-slot input guard.
The upstream TLS and BEP implementation is retained. Explicit peer keys,
no discovery/relay/UPnP, signed archive/control records, lease fencing and fresh
chunk nonces are separate checks. Chunk receipt validation now compares JSON
types as well as values: booleans cannot replace integer version, index or fence
fields in an otherwise valid signed response. This defect did not bypass the
signature requirement; it was a protocol validation weakness.

Fixed during real transport testing: repeatedly replacing an identical chunk
acknowledgement could prevent the peer from downloading a stable version.
Replies are now written/scanned only when needed. A completed assembly also
does not repeat its entire hash for every duplicate chunk; it validates the
completed file generation, with independent ArchiveStore readback still required.
The pinned Alpine tools place iptables in `/usr/sbin`; native bootstrap now
uses the verified path and continues to fail closed on setup failure.

Real disposable-container evidence exists for bounded native engine execution,
identity preservation, two WireGuard clients, blocked administrative ports and
cross-peer forwarding, and isolated peer revocation. WireGuard bootstrap fails
closed and its temporary private-key configuration is kept in bounded RAM.

The single-pair direct and embedded-WireGuard fixtures now exercise actual native engines, signed
lease/admission, fixed-slot delivery, pause/reopen, independent archive readback
and signed FINISH retirement with zero capabilities in the long-running processes.
The WireGuard fixture also disconnects and reconnects the client's test network;
delivery resumes from the receiver's durable position. Both sides retain zero
capabilities after bootstrap and have no published host ports in these fixtures.
Their artificial SecureTar framing is not a decryptable or restorable HA backup.
The fixture does not establish real HAOS volume durability or application lifecycle.

Additional evidence: two independent clients with the same archive slug completed
the actual NativeRuntime SourceWorker/ReceiverWorker path, independent readback
and FINISH in direct and embedded-WireGuard modes. One client's network was
disconnected/reconnected while the other remained connected. Server RAM stage
stayed below eight MiB in these small synthetic fixtures. Pairing is signed and
one-time; expiry, replay and failed persistence are covered by tests. These fixtures
substitute HA and the volume provider, so they do not prove genuine HA backups or
HAOS lifecycle. DNS names resolve inside the native jail. Bounded app rebootstrap
on DNS/mount changes is implemented and unit-tested; actual change/replug acceptance
is still open. A changed A record is not masked by an unchanged AAAA record.

Pending: full installed-app transfer and restarts at every commit boundary. A direct listener is discoverable by scanners; TLS
authentication does not prevent bandwidth exhaustion or kernel vulnerabilities.

## Privacy and independent installation

Review only tracked files, Git history and generated artifacts. Ignored working
directories are not distributable. A private local scan checks known infrastructure
identifiers without publishing those identifiers or its private input dictionary.
At this checkpoint, none of the checked private site names, domains, addresses,
personal names or local user paths occurred in tracked files or history.

The public publisher account remains in repository/image URLs, licence attribution
and Git noreply authorship. This is public provenance, not anonymity. Do not remove
copyright attribution or rewrite published history as a routine privacy fix.

Both apps must generate their own identities locally. Addresses, volume UUID,
quotas, names, timezone and schedules belong to installation configuration, not
source code. The receiver must not need the HA recovery key or the client's HA
token. Each app must install independently, using only documented standard HA
settings. No private infrastructure helper or SSH setup script belongs in a package.

## Interface and recovery download

The admin UI was exercised in a clean browser context against synthetic loopback
state: Client/Server forms render, mobile width 390px has no horizontal overflow,
periodic progress refresh preserves a form being edited, and creation/deletion
switches initially remain off. This does not substitute for a real Supervisor
Ingress installation. HTTP tests separately cover actual peer/admin checks, CSRF,
malformed requests, exact archive ranges and mid-download interruption without
appending JSON/error content to archive bytes. Archive download tickets are bound
to the initiating administrator and expire after 15 minutes; the underlying file
is fully verified before preparation and pinned while read.

An isolated blank HAOS guest cannot currently perform its standard Core update:
Supervisor reports no host internet connection. Registry HTTPS is reachable but
its official connectivity endpoint times out. Supervisor conditions, TLS and host
firewall have not been disabled to force acceptance. Native HAOS install/update,
backup/restore/uninstall, HDD disappearance/return and genuine restore remain
unpassed gates, not waived gates.

## Final fix pass and exact image checks — 2026-12-05

The single independent whole-branch review identified eleven important or critical
issues. The fix pass includes regression tests for these boundaries:

- Client: live address/route/DNS overlap checks before WireGuard mutation;
  explicit reconciliation after an uncertain initial backup request; historical
  inventory ownership; expired pairing/key reset with a fresh journal and no
  inferred deletion permission.
- Server: descriptor-anchored storage that cannot fall through an unmount onto
  the system disk; per-source locks and short SQLite transactions; retry after
  partial ENOSPC writes; read-only discovery of prior native Server vaults;
  an available administration page when an individual store fails.
- Interaction: a bounded long FINISH deadline, idempotent retirement, transport
  exception handling and fixed-slot input validation before engine allocation.
  Server setting changes explicitly revoke old pairings, preserve archives and
  require an app restart. They do not silently migrate the selected disk.

One minor interface item remains documented: Create Now feedback can be accepted
without a new job when scheduled creation is disabled or the day's job already
exists. This does not grant deletion permission or discard an archive.

The final runtime image is
`sha256:18ba0683b92f136e82b10ac0a0299a261b3e847da144a991f46a9ff49f55c712`.
It contains system OpenSSL 3.5.10 and cryptography 51.0.1 with embedded OpenSSL
4.1.1. The build separately checks both libraries; checking APK versions alone
would miss the wheel's embedded library. Packaged unconfigured Client and Server
PID1 startup, private identity permissions, zero capabilities and direct-management
rejection pass. The fresh Trivy database dated 2026-12-05 finds no OpenSSL or
Python vulnerability and no secret in this image.
The final Linux behavioral suite has 299 passing tests and no skipped tests.
Gitleaks and the private infrastructure-identifier scan found no owner secrets
or private identifiers in the 193-file public export or its Git history.

Three Go module-version findings remain in scanner output. A fresh govulncheck
binary scan finds no affected package or function linked into the exact executable
`494825bd5d5c918867d678a6851f78d82ae7c61a885b4301427152d58d7e7ac3`.
The narrowly scoped, expiring assessment is in `security/assessed-advisories.json`;
any different executable or additional finding fails the release gate. The image
is not described as having zero scanner findings.

Upstream inputs, 230 source/recipe files, patched Syncthing source and licence
notices are covered by pinned digests. Source bundles use only a clean Git archive
of this isolated public repository. Both the public files and all Git history,
plus the generated source artifact, must pass the final private-identifier and
secret checks before publication. Public publisher attribution is intentional.

## Release gates still open

- Native HAOS install, Ingress, update, boot/watchdog, app backup/restore/uninstall,
  physical mount disappearance/return and preservation of external archives.
- Genuine encrypted HA backup restoration and installed-app range downloads.
- Installed-app large-archive and actual endpoint/DNS-change acceptance.
- Final publication checks for anonymous image/source availability after upload.

The blank isolated HAOS guest remains healthy/supported, but the standard Core
update was again blocked on 2026-12-05: `no host internet connection`. Registry
HTTPS is reachable; the official connectivity endpoint is not. Supervisor
conditions, TLS, firewall and connectivity checks have not been disabled or faked.
The container tests substitute HA/volume services and artificial archive framing;
they do not satisfy these remaining gates. No production deployment has occurred.

No claim of exhaustive security, guaranteed immunity or completed release
acceptance is made. Publication must not present these unpassed gates as passed.
