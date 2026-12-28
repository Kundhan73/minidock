# A privileged Linux box to build and test minidock in (used on macOS/Windows).
FROM alpine:3.20 AS rootfs
RUN tar -cf /tmp/alpine.tar --exclude=./proc/* --exclude=./sys/* --exclude=./dev/* \
        --exclude=./tmp/* --exclude=./etc/resolv.conf --exclude=./etc/hosts \
        --exclude=./etc/hostname -C / .

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential iproute2 iptables iputils-ping curl ca-certificates procps python3 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=rootfs /tmp/alpine.tar /opt/alpine.tar
COPY scripts/entrypoint.sh /usr/local/bin/entrypoint.sh
WORKDIR /src
ENTRYPOINT ["entrypoint.sh"]
