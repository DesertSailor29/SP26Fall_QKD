# The tests in one throwaway container with its own KDC: nothing here touches the demo's
# containers or volumes. Build from krb5/ (see README.md, "Tests").
FROM debian:trixie-slim

ENV DEBIAN_FRONTEND=noninteractive PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    python3-gssapi \
    python3-pytest \
    krb5-user \
    krb5-kdc \
    krb5-admin-server \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /krb5
COPY app ./app
COPY tests ./tests

CMD ["python3", "-m", "pytest", "-v", "-p", "no:cacheprovider", "tests"]
