# One image for Alice and Bob: Python, python-gssapi and the MIT Kerberos client tools (kinit, klist).
FROM debian:trixie-slim

ENV PYTHONUNBUFFERED=1
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    python3-gssapi \
    krb5-user \
    && rm -rf /var/lib/apt/lists/*

COPY krb5.conf /etc/krb5.conf

WORKDIR /app
COPY bb84.py krb.py alice.py bob.py ./

CMD ["sleep", "infinity"]
