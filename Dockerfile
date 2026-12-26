# syntax=docker/dockerfile:1
# Supply the verified upstream compiler as the named context rattle_toolchain.
# No project binaries, compiler cache or private state in the default context.
FROM --platform=linux/amd64 alpine:3.23 AS builder
RUN apk add --no-cache bash coreutils tar zstd
WORKDIR /src
COPY --from=rattle_toolchain /rattle-x86_64-linux.tar.zst /tmp/rattle-x86_64-linux.tar.zst
RUN --network=none cd /tmp \
    && echo '71fce15c5c67b74e81a5236d9e5d1a3018adb6ad7244cd82bafa6cd810b3d78f  rattle-x86_64-linux.tar.zst' | sha256sum -c - \
    && mkdir /toolchain \
    && tar --zstd --extract --file=/tmp/rattle-x86_64-linux.tar.zst --directory=/toolchain --no-same-owner \
    && test -x /toolchain/rattle-x86_64-linux/bin/rattle-run
COPY core-source-v07/ ./core-source-v07/
COPY scripts/build-native.sh ./scripts/build-native.sh
RUN --network=none RATTLE_HOME=/toolchain/rattle-x86_64-linux sh ./scripts/build-native.sh /out

FROM alpine:3.23
WORKDIR /opt/rv
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
RUN case "$(apk --print-arch)" in \
      aarch64) apk add --no-cache ca-certificates nginx openssl python3 qemu-x86_64 ;; \
      x86_64) apk add --no-cache ca-certificates nginx openssl python3 ;; \
      *) echo 'Supported runtime architectures: linux/amd64 and linux/arm64' >&2; exit 2 ;; \
    esac \
    && python3 -c 'import sqlite3, ssl, hashlib; assert sqlite3.sqlite_version and hashlib.pbkdf2_hmac' \
    && openssl list -tls-groups -tls1_3 | grep -qw X25519MLKEM768
COPY *.py *.css *.conf rv-arm-launch.sh ./
COPY ui-fonts/ ./ui-fonts/
RUN (cd ui-fonts && sha256sum -c SOURCES.sha256)
COPY ui-locales/en.json ui-locales/ru.json ./ui-locales/
COPY THIRD_PARTY/ /usr/share/doc/rattlevcs/
COPY --from=builder /out/ ./guest/
RUN (cd guest && sha256sum -c NATIVE-BUILD.sha256) \
    && chmod 0555 guest/rv-core guest/rv-pack guest/rv-indexpack guest/rv-blobstream guest/rv-deltastream rv-arm-launch.sh \
    && if [ "$(apk --print-arch)" = aarch64 ]; then \
         ln -s /usr/bin/qemu-x86_64 guest/qemu-x86_64; \
         for bin in rv-core rv-pack rv-indexpack rv-blobstream rv-deltastream; do ln rv-arm-launch.sh "$bin"; done; \
       else \
         for bin in rv-core rv-pack rv-indexpack rv-blobstream rv-deltastream; do ln "guest/$bin" "$bin"; done; \
       fi \
    && mkdir -p /data /forge /lfs /run/rv-tls \
    && chown 65532:65532 /data /forge /lfs && chmod 0700 /data /forge /lfs \
    && test -z "$(command -v git)"
USER 65532:65532
# No published host port and no automatic volume; attach an explicit private volume.
ENTRYPOINT ["python3","/opt/rv/pilot.py"]
