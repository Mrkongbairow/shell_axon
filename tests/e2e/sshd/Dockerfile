# Disposable Linux/OpenSSH target for Shellaxon end-to-end testing.
#
# This image exists so that real SSH, PTY and SFTP behaviour can be exercised
# against a throwaway server that is rebuilt from scratch at will. It must never
# be pointed at anything a human depends on.
#
# Design notes:
#   * A non-root account, because the trial boundary is "supervised use against a
#     disposable host", and root-only shells hide permission bugs.
#   * Password auth is enabled so credential-vault round-trips can be tested.
#   * SFTP subsystem is enabled so the transfer and mutation paths are reachable.
#   * The host keys are deliberately NOT baked into the image: they are generated
#     on first start into a volume, so `reset` produces genuinely new fingerprints
#     and the first-trust / changed-key flows can be tested honestly.
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        openssh-server \
        ca-certificates \
        procps \
        cron \
        docker.io \
    && rm -rf /var/lib/apt/lists/*

# A non-root operator account. The password is intentionally trivial: this
# container is a test fixture, not a deployment.
ARG E2E_USER=shellaxon
ARG E2E_PASSWORD=shellaxon-e2e
RUN useradd --create-home --shell /bin/bash "${E2E_USER}" \
    && echo "${E2E_USER}:${E2E_PASSWORD}" | chpasswd

# Exported so the entrypoint can chown the fixture volume to the same account.
ENV E2E_USER=${E2E_USER}

# SFTP fixture directory. Its contents are seeded by the entrypoint, because the
# directory is a volume at runtime and would otherwise mask anything written here.
RUN mkdir -p /srv/shellaxon-e2e/nested

RUN mkdir -p /run/sshd /etc/ssh/keys

COPY entrypoint.sh /usr/local/bin/shellaxon-e2e-entrypoint
RUN chmod +x /usr/local/bin/shellaxon-e2e-entrypoint

EXPOSE 22

HEALTHCHECK --interval=5s --timeout=3s --start-period=5s --retries=12 \
    CMD pgrep -x sshd >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/shellaxon-e2e-entrypoint"]
