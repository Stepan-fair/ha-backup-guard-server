# Third-party components and corresponding sources

Backup Guard's own Python/controller code is MIT. Embedded components retain
their original licences. Syncthing is MPL-2.0; the changes under `engine_guard/`
are also MPL-2.0. The compiled runtime identifies as `v2.1.7-bg.1` and is not an
official Syncthing binary. Its source archive/toolchain hashes and patch location
are recorded in `syncthing.lock.json`.

The patch validates incoming index names, count, file types, sizes, block offsets
and bounded metadata before model/database handling. Payload slots are at most
1 MiB, each control file at most 64 KiB, and wire/decompressed messages at most
2 MiB. Both applications use the same contract; general file synchronization is
not supported. Tests run in the offline engine build. All upstream copyright and
licence files remain available with the corresponding sources.

`corresponding-sources.lock.json` pins the exact Alpine recipes, source archives,
patches, install scripts and configuration inputs by digest. Recipes correspond
to the commit identifiers in installed APK metadata, including base-image
components. Downloaded recipes are data and are never executed by our bundler.
`build-inputs.lock.json` separately pins the actual signed APKs/Python wheels.

Build the source artifact from a clean public commit:

```sh
python3 tools/source_bundle.py --output /tmp/backup-guard-corresponding-sources.tar.gz
```

The artifact contains the complete vendored Syncthing source archive, upstream
Alpine source/recipe inputs, and a Git archive of this public repository including
the Dockerfile and exact modifications. CI publishes it and its SHA-256 on the
GitHub release before distributing the tested container. The matching source
artifact must remain available for as long as that binary release is offered.

This repository does not replace or relicense upstream components. Build and
relink using their included recipes/licences and the Dockerfile; no device-specific
key or restricted installation credential is required for a modified build.
