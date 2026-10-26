FROM python:3.14-slim

WORKDIR /app
ENV PYTHONUNBUFFERED=1

# System dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Unprivileged runtime account with a fixed UID/GID (10001) so volume and
# bind-mount ownership can be set predictably on the host.
RUN groupadd --system --gid 10001 dfnetx \
    && useradd --system --uid 10001 --gid dfnetx --home-dir /app --no-create-home \
       --shell /usr/sbin/nologin dfnetx

# Copy application (secrets, private keys, scratch files and local databases
# are excluded by .dockerignore). Code stays root-owned and read-only to the app.
COPY . .

# Create all necessary data directories and hand only the writable locations to
# the runtime user: /data plus the package directories whose SQLite stores still
# default to the source tree (threat-engine profile/campaign/context stores and
# the prediction/investigation store fallbacks).
RUN mkdir -p /data/rule-repository /data/custom-rules/active /data/custom-rules/archived \
             /data/event_bus /data/predictions /data/investigations \
             /data/exports /data/connectors \
    && chown -R dfnetx:dfnetx /data \
    && chown dfnetx:dfnetx \
       /app/dfnetx_core/threat_engine/profiles \
       /app/dfnetx_core/threat_engine/campaign_memory \
       /app/dfnetx_core/threat_engine/context \
       /app/dfnetx_core/prediction_engine/storage \
       /app/dfnetx_core/investigation_engine/storage

VOLUME ["/data"]

EXPOSE 8000

USER 10001:10001

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
