Backup Guard Client and Server for Home Assistant OS (amd64).

**0.3.0-rc.1 is a prerelease for installation acceptance, not a stable release.**
Native HAOS installation/lifecycle and genuine encrypted backup restoration have
not completed acceptance. Keep automatic local deletion disabled. Preserve the
old delivery path and archives until the new setup passes verification.

Requires HA Core 2026.12.0+, HAOS amd64 and, for Server, a separately registered
ext4 share disk. Add this repository to the HA application store, install Server
on the receiving HA and Client on each sending HA, then use their admin interfaces.
Existing Source 0.2 users must read docs/migration-0.3.md before updating.

Independent sender and multi-client archive server, administrative Ingress setup,
direct authenticated TLS or embedded WireGuard, resumable transfer, independent
archive readback and calendar retention. Local deletion remains disabled until
the administrator confirms a genuine successful restore for the current key.

Read both applications' DOCS and SECURITY.md before use. Source modifications to
Syncthing enforce the application's fixed-slot limits; this is not an official
Syncthing build or a general-purpose file synchronizer. Corresponding sources,
Alpine recipes, build instructions and source patches accompany this release.
