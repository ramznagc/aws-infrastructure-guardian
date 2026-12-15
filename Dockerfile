FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements-runtime.txt .
RUN pip install --no-cache-dir -r requirements-runtime.txt \
    && groupadd --system guardian \
    && useradd --system --gid guardian --create-home guardian \
    && mkdir -p /app/reports \
    && chown -R guardian:guardian /app

COPY --chown=guardian:guardian src/ ./src/

USER guardian

CMD ["python", "-m", "src.guardian"]
