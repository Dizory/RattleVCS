# SPDX-License-Identifier: MIT
# Build with rust/ as the reviewed, secret-free source context.
FROM debian:trixie-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends cargo rustc gcc libc6-dev libssl-dev zlib1g-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --release --locked --offline -p rv-ssh-git -j1

FROM debian:trixie-slim
COPY --from=build /src/target/release/rv-ssh-git /usr/local/bin/rv-ssh-git
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server zlib1g libssl3t64 && \
    rm -rf /var/lib/apt/lists/* && rm -f /etc/ssh/ssh_host_* && \
    useradd --uid 65531 --user-group --home-dir /var/empty/rv-git --no-create-home --shell /usr/local/bin/rv-ssh-git --password x git && \
    useradd --uid 65530 --user-group --home-dir /var/empty/rv-git --no-create-home --shell /usr/sbin/nologin rv-ssh-lookup && \
    install -d -m 0555 /var/empty/rv-git && \
    install -d -m 0755 /run/sshd /etc/rattlevcs-git-ssh
COPY owner/ssh/sshd_config /etc/ssh/sshd_config.rattlevcs
COPY owner/ssh/sshd_config.registered /etc/ssh/sshd_config.registered
EXPOSE 2222
ENTRYPOINT ["/usr/sbin/sshd", "-De", "-f", "/etc/ssh/sshd_config.rattlevcs"]
