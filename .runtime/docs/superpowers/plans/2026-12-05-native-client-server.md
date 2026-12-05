# Native Backup Guard Client / Server Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Publish installable HAOS Client and multi-client Server with human setup, direct/WireGuard modes, bounded resumable transfer and verified retention.
**Architecture:** Reuse the signed control, archive verifier and HA adapter. Add native lifecycle/UI, explicit pairing, bounded chunk transport, and per-client workers on one confined official Syncthing engine. WireGuard is an optional kernel tunnel in the private container network namespace, configured before privilege drop.
**Tech Stack:** Python 3.14, pinned upstream Syncthing, Linux WireGuard/wireguard-tools, iproute2 and iptables, HA Supervisor/Ingress, SQLite, existing cryptography package. No new public control API.
**Spec:** ../specs/2026-12-05-native-client-server-design.md

## Global Constraints

- Exactly direct and WireGuard; relays/discovery/UPnP disabled. No silent mode fallback.
- Client is the sender; Server accepts separate HA instances. Preserve installed source slug for upgrade.
- No SSH for end-user configuration; no Docker socket/host PID/SYS_ADMIN/SYS_MODULE/host_network.
- NET_ADMIN is permitted only for container WG bootstrap; all long-running workers have zero capabilities.
- No publication of real addresses, identifiers, private infrastructure context, keys or archives.
- No production deployment: owner installs release, then live acceptance. Keep old archive and source copies.
- Stop and notify on capacity exhaustion, never shorten history. Pruning remains gated by actual restore.
- Existing v0.2 tests and live delivery do not validate changed runtime or native lifecycle.

## Review Focus

- A mounted HDD vanishes while a directory FD remains: no fallback writing on SSD; Task 3 tests detached/replaced mount.
- Two HA instances use identical backup slugs: separate ownership and reservations; Task 4 collision/race tests.
- Mode changes with queued data and old invitations: no public fallback or stale pairing; Tasks 2/5/6 tests.
- A partial component backup or changed scope tries to displace system history: reject unsafe replacement; Task 4 tests policy revisions.
- Restoring stale app state must not recreate old deletion authority: Tasks 5/7 validate new identity and preserved archive inventory.

## Task 1: Prove native isolation prerequisites

Files: tests/test_native_bootstrap.py, guardlib/native_bootstrap.py; isolated disposable Linux fixture under private tooling (never publish runtime).
Interfaces: `bounded_stage(path: Path) -> StageIdentity`, `exec_engine_fd(binary_fd: int, jail: Path, args: tuple[str,...]) -> NoReturn`.
- [ ] Failing tests: reject normal filesystem/oversized tmpfs/symlink/wrong owner; engine retains neither controller token nor capabilities or writable SSD paths.
- [ ] Implement fixed `/dev/shm` bounded jail and verified executable FD; do not make writable memory executable or weaken mount flags.
- [ ] Run real pinned Syncthing generate/serve in read-only, network-none disposable container with 64MiB shm. Verify no `/proc`, no private paths, CapEff=0/NoNewPrivs, successful bounded file transfer in paired test containers.
- [ ] Verify ENOSPC is confined to stage; then real HAOS fixture mount/restore/uninstall. Stop release if native prerequisites cannot be proven.
- [ ] Commit proved code and record exact evidence, distinguishing Docker proof from HAOS lifecycle proof.

## Task 2: Explicit network settings and WireGuard bootstrap

Files: guardlib/network.py, tests/test_network.py, Dockerfile, third_party/wireguard-tools.lock.json, translations used in Task 6.
Interfaces: `validate_network(options: dict, role: str) -> dict`; `wireguard_plan(config: dict, peers: list[dict]) -> list[list[str]]`; `bootstrap_network(...) -> NetworkBinding` with listener/peer addresses.
- [ ] RED tests: direct IP/DNS/port validation; WG /32 keys/addresses/MTU/keepalive; reject hooks, default routes, endpoint URLs/userinfo, duplicate peers, conflicting networks and disabled-mode fields.
- [ ] Implement pure canonical validators and fixed argv plans. WG secret paths fixed; no arbitrary commands/config hooks.
- [ ] Add pinned tools and Linux integration: container interface only, client Server /32 route, WG INPUT allow only transfer and FORWARD deny, no host-route modification, no direct TCP listener in WG mode.
- [ ] GREEN tests with genuine two-peer handshake, invalid keys, revoked peer, cross-peer/LAN/Ingress rejection, direct mode without WG, and kernel-unavailable fail closed.
- [ ] Commit. UI must identify whether the next action requires TCP or UDP forwarding and where to enter the settings.

## Task 3: Native HDD identity and durable bounded transfer

Files: guardlib/native_volume.py, guardlib/chunks.py, tests/test_native_volume.py, tests/test_chunks.py; adapt runtime/launcher/transport without weakening legacy checks.
Interfaces: `NativeVolume.check() -> VolumeIdentity`; `ChunkReceiver.admit(record, chunk_manifest)`, `accept(index, path) -> receipt`, `complete() -> Path`; `ChunkSender.next(receipts) -> Chunk`.
- [ ] RED tests for wrong/missing UUID, system disk, symlinks, state rollback, out-of-order/duplicate/corrupt chunks and stale inode/source generation.
- [ ] Preserve independent full archive hash; bounded 8MiB chunks, durable bitmap/journal only after fsync, max one unacknowledged slot per active client initially. Persist data to controller-only HDD work files; no engine access to vault.
- [ ] Atomically publish without overwrite after complete HDD readback; use global reservations for partial + independent archive + reserve. No whole-file SSD staging.
- [ ] Genuine engine restart/interrupted-link tests: completed chunks survive; only uncommitted chunks repeat; no unbounded engine index/tombstone growth.
- [ ] Commit after Linux tests; do not claim portable filesystem durability from mocked fsync alone.

## Task 4: Multi-client orchestration and configurable retention

Files: guardlib/server.py, guardlib/client.py, guardlib/storage.py, guardlib/service.py, tests/test_multi_client.py, tests/test_retention.py.
Interfaces: `ClientRegistry` owns immutable namespace; `ServerRuntime` creates per-client journals/channels/workers; `Policy` carries timezone/time/scope/local count and global/per-client budget.
- [ ] RED tests: same slug across clients, global budget reservation races, one offline peer, fair scheduling, unknown archive protection, calendar overlap, late delivery and changed scope.
- [ ] Reuse signed lease/job controls and fresh deletion challenge; wire native chunks into existing workflow. Separate local count=1 replacement sequence and count=2 safe temporary third.
- [ ] Add status/actions pause/resume/create/recheck and periodic scrub. Schedule respects timezone and missed job without creating backlog storms.
- [ ] GREEN crash tests for each publication/deletion transition; all old safety regression tests remain passing.
- [ ] Commit.

## Task 5: Pairing and recovery without manual keys

Files: guardlib/pairing.py, guardlib/configuration.py, tests/test_pairing.py, tests/test_configuration.py.
Interfaces: `make_invitation`, `accept_invitation`, `confirm_response`, `revoke_client`; JSON envelopes with version/mode/server identity/client identity/nonce/expiry/MAC/signature.
- [ ] RED tests for tampering, expiry, replay, swapped modes, duplicate instance, weak/extra fields, transaction interruption and identity rollback.
- [ ] Locally generate Ed25519, Syncthing and optional WG private keys. Exchange only public identity and one-time challenge; 15-minute/256-bit invitation; bound sizes; explicit confirmation on Server.
- [ ] Persist pairing atomically; restart applies peer changes safely. Revocation preserves history. Reinstall never silently adopts an old identity or deletion acceptance.
- [ ] Expose actual restore acceptance separately from checksum/decryption; bind to backup hash and current recovery fingerprint, never include recovery key in Server/export.
- [ ] GREEN tests and commit.

## Task 6: Human interface and two HA app packages

Files: guardlib/web.py, guardlib/static/*, backup_source/config.json + DOCS.md + translations, backup_server/config.json + DOCS.md + translations; __main__.py.
Interfaces: Ingress-only GET state/forms, CSRF protected bounded POST actions; runtime commands through internal queue; no public administrative listener.
- [ ] RED HTTP tests for non-Ingress caller, non-admin, missing CSRF, large body, secret leak, unknown route/action and HTML injection.
- [ ] Wizard shows direct vs WG settings, copy invitation/reply, disk selection, per-client quota, schedule/composition, actual progress and remedy. Secret values are never in ordinary JSON state/logs; explicit protected copy only.
- [ ] Native auto boot/watchdog; unconfigured/absent disk remains healthy waiting state. Include backward migration screen for old Source; retain local archives and stop unsafe automatic action.
- [ ] Browser/UI pass plus self-contained Russian guides with values/where-to-get, TCP versus UDP router rule, WG subnet/MTU/keepalive, no default route and restore steps.
- [ ] Commit.

## Task 7: Disposable HAOS acceptance and branch security review

Files: tests/native_acceptance/*, SECURITY.md, CHANGELOG.md; evidence private except synthetic test specifications.
- [ ] Run Linux suite with real transport/direct+WG; fresh HAOS installation, mount absence/return, host reboot, app update/backup/restore/uninstall and share restore with sentinel archive.
- [ ] Genuine clean setup of Server and two Clients; verify no secrets in logs/export/backup, genuine archive readback and isolated restore process.
- [ ] Fresh whole-branch review required by executing-plans; fix important findings with RED→GREEN tests, then appropriate regression suite.
- [ ] Scan tracked files + complete public history + final image for secrets/private identifiers, vulnerabilities and licenses. No blanket vulnerability exceptions.
- [ ] Commit evidence summary with exact tested versions and untested limits.

## Task 8: Publish and hand over installation

Files: repository.yaml, README.md, .github/workflows/build.yml, version manifests and release notes.
- [ ] Publish only isolated repository after all release gates; verify CI and anonymous image pull for exact digest, app catalog exposes Client and Server.
- [ ] Give owner repository link and short Server-then-Client installation/configuration steps; do not install production apps for them.
- [ ] After owner installs, continue real-host acceptance: settings/permissions, two sites, correct HDD, network mode, delivery/hash/decryption, restore, reboot and scheduled cycle; cleanup only after acceptance.

Self-review: all spec sections assigned; study-gate failure is a release blocker, not permission to weaken security. Implementation is authorized by the owner's repeated request to make and publish the two apps; installation boundary remains theirs.
