# One image for every party (alice, bob, eve) and every mode (none, psk, kerberos); the
# container's command picks the role. Debian's python3-gssapi is used because pip cannot build
# gssapi on a slim image without compilers.
FROM debian:trixie-slim

ENV DEBIAN_FRONTEND=noninteractive PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/app/src
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-numpy python3-gssapi krb5-user \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY src ./src

ENTRYPOINT ["python3", "-m", "qkdsim.node"]
