# Mirrors production: Debian 13 (trixie) system Python 3.13 with paramiko and
# its crypto stack from the distro (python3-paramiko 3.5.1, cryptography 43,
# bcrypt 4.2, PyNaCl 1.5 - the exact Debian packages production runs).
FROM debian:trixie-slim

# openssh-client only for the one-time host-key generation in the entrypoint.
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 python3-paramiko openssh-client \
    && rm -rf /var/lib/apt/lists/*

# Same uid/gid as the production "fakeshell" system user.
RUN groupadd -r -g 982 fakeshell \
    && useradd -r -u 991 -g 982 -d /home/fakeshell -M -s /usr/sbin/nologin fakeshell

# Production layout: package at /opt/fakeshell, run from WorkingDirectory=/opt
# as `python3 -B -m fakeshell.<module>`.
WORKDIR /opt
COPY fakeshell /opt/fakeshell
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 0755 /usr/local/bin/docker-entrypoint.sh

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
# Overridden per service in docker-compose.yml:
#   fakeshell-ssh    -> ssh_server    (port 2222)
#   fakeshell-telnet -> telnet_server (port 23)
CMD ["ssh_server"]
