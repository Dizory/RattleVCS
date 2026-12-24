# Build only from a reviewed, allowlisted source context produced by stage_source.py.
# No QEMU in the image: use native runners on each TARGETARCH.
FROM debian:trixie-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends cargo rustc gcc libc6-dev libssl-dev libsqlite3-dev zlib1g-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . /src/
RUN cargo build --release --workspace --bins --locked --offline -j1 && \
    mkdir /out && while IFS= read -r name; do test -n "$name" && install -m 0755 "/src/target/release/$name" "/out/$name"; done < /src/production-binaries.txt

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends libssl3t64 libsqlite3-0 zlib1g ca-certificates && rm -rf /var/lib/apt/lists/* && \
    install -d -o 65532 -g 65532 -m 0700 /state && \
    for cmd in git python python3 qemu-x86_64 qemu-aarch64 rattle; do ! command -v "$cmd" || exit 1; done
COPY --from=build /out/ /usr/local/bin/
COPY --from=build /src/NOTICE/ /usr/share/doc/rattlevcs/
USER 65532:65532
WORKDIR /state
ENTRYPOINT ["/usr/local/bin/rv"]
CMD ["--help"]
