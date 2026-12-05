FROM golang:1.27.4-alpine@sha256:ea30e25680a5470bac02b08bb0e0a735fb75bd0ab7d431b9b95ee0abef362586 AS engine
ADD --checksum=sha256:5b84abd0e8b187f618fb2c38c37fa37ce0b377a275d3e0b981bad94176a24afa https://github.com/syncthing/syncthing/releases/download/v2.1.7/syncthing-source-v2.1.7.tar.gz /build/source.tar.gz
ENV CGO_ENABLED=0 GOFLAGS=-mod=vendor GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOMAXPROCS=2 \
    SOURCE_DATE_EPOCH=1792526078 BUILD_USER=builder BUILD_HOST=ha-backup-guard
COPY third_party/engine_guard /build/guard
RUN --network=none tar -xzf /build/source.tar.gz -C /build && \
    cd /build/syncthing && go run /build/guard/apply.go /build/syncthing && \
    gofmt -w lib/protocol/protocol.go lib/protocol/backup_guard*.go && \
    go test ./lib/protocol -run TestBackupGuard -count=1 && \
    go run build.go -no-upgrade -version v2.1.7-bg.1 build
RUN --network=none mkdir -p /build/upstream-licenses && \
    find /build/syncthing -type f \( -iname 'license*' -o -iname 'notice*' -o -iname 'copying*' -o -iname 'copyright*' \) | \
    while IFS= read -r file; do \
      relative="${file#/build/syncthing/}"; \
      mkdir -p "/build/upstream-licenses/$(dirname "$relative")"; \
      cp "$file" "/build/upstream-licenses/$relative"; \
    done

FROM python:3.14.10-alpine@sha256:76c65fc8c52c4d375e958298d9f66198b8fb6b06416c0e5500bf710c19cbaa77
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
COPY build_inputs /build/inputs
COPY third_party/build-inputs.lock.json /build/inputs.lock.json
COPY tools/fetch_build_inputs.py /build/verify_inputs.py
RUN --network=none python3 /build/verify_inputs.py --verify-only --lock /build/inputs.lock.json --output /build/inputs && \
    apk add --no-cache --no-network /build/inputs/*.apk
COPY requirements.lock /build/requirements.lock
COPY tools/check_crypto_baseline.py /build/check_crypto_baseline.py
RUN --network=none pip install --no-index --find-links=/build/inputs --no-cache-dir --only-binary=:all: --require-hashes -r /build/requirements.lock && \
    pip check && python3 /build/check_crypto_baseline.py && pip uninstall --yes pip && rm -rf /usr/local/lib/python3.14/ensurepip /build
COPY --from=engine /build/syncthing/syncthing /usr/local/bin/syncthing
RUN mkdir -p /usr/local/share/backup-guard && \
    sha256sum /usr/local/bin/syncthing | cut -d ' ' -f 1 > /usr/local/share/backup-guard/engine.sha256 && \
    chmod 644 /usr/local/share/backup-guard/engine.sha256
COPY --from=engine /build/syncthing/LICENSE /licenses/syncthing-MPL-2.0.txt
COPY --from=engine /build/upstream-licenses /licenses/syncthing-dependencies
COPY --from=engine /usr/local/go/LICENSE /licenses/go-BSD.txt
COPY LICENSE /licenses/ha-backup-guard.txt
COPY third_party/syncthing.lock.json /licenses/syncthing-source.json
COPY third_party/licenses /licenses/system-components
COPY third_party/engine_guard /licenses/engine-modifications
COPY third_party/apk-packages.json third_party/corresponding-sources.lock.json /licenses/
WORKDIR /app
COPY guardlib /app/guardlib
ENTRYPOINT ["python3", "-m", "guardlib.native_app"]
