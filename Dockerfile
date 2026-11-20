# LeakLens container image
# Owner: Fizuli Gasimov (Reporting & CI/CD Engineer)
#
#   docker build -t leaklens .
#   docker run --rm -v "$PWD:/target:ro" leaklens scan /target
FROM python:3.12-slim

LABEL org.opencontainers.image.title="LeakLens" \
      org.opencontainers.image.description="Git-history secret detection and exposure prioritization" \
      org.opencontainers.image.source="https://github.com/lalamaharramli/LeakLens" \
      org.opencontainers.image.licenses="MIT"

# git is the only system dependency. Mounted repositories are owned by the host user,
# so mark every directory safe (read-only scanning; no hooks are executed by git log).
RUN apt-get update \
 && apt-get install -y --no-install-recommends git \
 && rm -rf /var/lib/apt/lists/* \
 && git config --system --add safe.directory '*'

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY leaklens ./leaklens
RUN pip install --no-cache-dir ".[dashboard]"

# Run as an unprivileged user.
RUN useradd --create-home --uid 1000 leaklens \
 && mkdir -p /work/reports /work/demo \
 && chown -R leaklens:leaklens /work
USER leaklens
WORKDIR /work

ENTRYPOINT ["leaklens"]
CMD ["--help"]
