FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_ENV=production \
    HOST=0.0.0.0 \
    PORT=8080 \
    WEB_CONCURRENCY=1

WORKDIR /app

RUN groupadd --system sentinel && useradd --system --gid sentinel --home-dir /app sentinel

COPY requirements-prod.txt ./
RUN pip install --no-cache-dir -r requirements-prod.txt

COPY --chown=sentinel:sentinel . .
USER sentinel

EXPOSE 8080
CMD ["sh", "-c", "DATABASE_URL=${MIGRATION_DATABASE_URL} alembic upgrade head && uvicorn dashboard:app --host ${HOST} --port ${PORT} --workers ${WEB_CONCURRENCY}"]
