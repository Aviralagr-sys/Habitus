# Build:  docker build -f deploy/Dockerfile -t chronosops .
FROM node:22-slim AS web
WORKDIR /app/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONPATH=/app/src:/app
WORKDIR /app
COPY pyproject.toml ./
COPY deploy/requirements.lock ./requirements.lock
RUN pip install --no-cache-dir -r requirements.lock
COPY src ./src
COPY analysis ./analysis
COPY --from=web /app/frontend/dist ./frontend/dist
RUN useradd -r -u 10001 chronos && mkdir -p /data && chown chronos /data
USER chronos
VOLUME /data
EXPOSE 8765
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8765/api/health')"
CMD ["python", "-m", "telemetry.gateway", "--host", "0.0.0.0", "--port", "8765", "--data-dir", "/data", "--behind-proxy"]
