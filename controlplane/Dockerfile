FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md LICENSE deploy.py accounts.py billing.py controlplane.py controlstate.py ./
COPY iam ./iam
COPY controlplane/entrypoint.sh /app/entrypoint.sh
RUN pip install --no-cache-dir . \
    && chmod 755 /app/entrypoint.sh

ENV PORT=8080
ENV PYTHONUNBUFFERED=1
ENV CLOUDEASE_CONTROL_DB=/var/lib/cloudease/control.sqlite
EXPOSE 8080
CMD ["/app/entrypoint.sh"]
