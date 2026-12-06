FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    HP_DATA_DIR=/data

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
 && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin honeypot \
 && mkdir -p /data && chown honeypot:honeypot /data

COPY honeypot/ honeypot/
COPY dashboard/ dashboard/
COPY analyzer/ analyzer/
COPY collector/ collector/

USER honeypot
CMD ["python", "-m", "honeypot.main"]
