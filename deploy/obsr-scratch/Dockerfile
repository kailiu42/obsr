# syntax=docker/dockerfile:1
# Build from the repository root, using the pinned workspace toolchain and lockfile.
FROM registry.suse.com/bci/bci-micro:16.1@sha256:bb5b2ba7a30ebb22788cb4dbb850b54b1518d1465d00955b3b9e65edbcd22c3e AS micro
FROM registry.suse.com/bci/bci-base:16.1@sha256:fed23011e595418cdaeec77d697a04d738905eb8703d4eea5ad2d265c9da4755 AS base

FROM base AS build
RUN zypper --non-interactive install --no-recommends rustup gcc gcc-c++ cmake make perl \
    && zypper clean --all \
    && rpm -q --qf '%{VERSION}\n' glibc > /builder-glibc-version
ENV PATH="/root/.cargo/bin:${PATH}"
WORKDIR /src
COPY rust-toolchain.toml .
RUN rustup toolchain install
COPY . .
RUN cargo build --locked --release -p obsr-scratch --bins \
    && install -Dm755 -t /out target/release/obsr-scratch target/release/obsr-scratch-runc \
    && cc -std=c17 -O2 -Wall -Wextra -Werror deploy/obsr-scratch/mount-check.c \
        -o /out/obsr-scratch-mount-check

# Export host binaries with the build engine's local-output mode.
FROM scratch AS host-binaries
COPY --from=build /out/ /

FROM base AS webhook-rootfs
COPY --from=micro / /rootfs/
COPY --from=build /builder-glibc-version /builder-glibc-version
RUN zypper --non-interactive install --no-recommends findutils \
    && zypper --non-interactive --installroot /rootfs install --no-recommends libgcc_s1 \
    && zypper --installroot /rootfs clean --all \
    && find /rootfs -type f -perm /6000 -exec chmod a-s {} + \
    && test "$(cat /builder-glibc-version)" = "$(rpm --root /rootfs -q --qf '%{VERSION}\n' glibc)"

FROM scratch AS webhook
COPY --from=webhook-rootfs /rootfs/ /
COPY --from=build /out/obsr-scratch /usr/bin/obsr-scratch
USER 10001:10001
ENTRYPOINT ["/usr/bin/obsr-scratch"]
