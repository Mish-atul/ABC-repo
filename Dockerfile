# One image serves the API and the built interface. The scan worker is never started from it in a hosted copy.
FROM node:24-alpine AS ui
WORKDIR /ui
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-fund --no-audit
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
COPY backend/requirements.txt backend/
RUN pip install --no-cache-dir -r backend/requirements.txt && useradd --system --uid 10001 --create-home kav
COPY backend/app backend/app
COPY backend/migrations backend/migrations
COPY backend/alembic.ini backend/
COPY config config
COPY data data
COPY --from=ui /ui/dist frontend/dist
RUN mkdir var && chown kav var
USER kav
WORKDIR /srv/backend
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s CMD ["python", "-c", "import os,urllib.request as u; u.urlopen(f\"http://127.0.0.1:{os.environ.get('PORT','8000')}/api/v1/health\", timeout=4)"]
CMD ["sh", "-c", "python -m app.manage hosted-start && exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --no-access-log --proxy-headers --forwarded-allow-ips='*'"]
