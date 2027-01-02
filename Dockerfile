# Digest-pinned so a rebuild of the same commit resolves the same base
# image. Dependabot (docker ecosystem) bumps the digest.
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

# git lists the files the checkout tracks: the code a model's answers cite is
# read only from those, and without git no cited span is read at all.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

COPY requirements-all.lock /tmp/requirements-all.lock
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements-all.lock

COPY . /action
RUN pip install --no-cache-dir --no-deps "/action[all]"

# The parsers for languages other than Python, each checked against the hash
# the package names. A run reads them from here and fetches nothing; the
# directory belongs to root, so a run cannot change them either.
ENV MIPITI_PARSERS_DIR=/opt/mipiti/parsers
RUN mipiti-verify parsers install && mipiti-verify parsers check

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# Hardening: run as non-root user (CTRL-14)
RUN useradd --create-home --shell /bin/bash verifier
USER verifier

ENTRYPOINT ["/entrypoint.sh"]
