FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md LICENSE deploy.py accounts.py billing.py controlplane.py ./
COPY iam ./iam
RUN pip install --no-cache-dir .

ENV PORT=8080
EXPOSE 8080
CMD ["python", "controlplane.py"]
