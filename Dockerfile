FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    BOT_TRANSFER_DATA=/var/lib/bot-transfer/storage
WORKDIR /app
COPY requirements.txt ./
RUN python -m pip install --no-cache-dir --disable-pip-version-check -r requirements.txt \
    && install -d -m 0700 -o 10001 -g 10001 /var/lib/bot-transfer/storage
COPY bot_transfer/ ./bot_transfer/
USER 10001:10001
EXPOSE 8000
CMD ["python", "-m", "uvicorn", "bot_transfer.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-access-log", "--no-proxy-headers", "--limit-concurrency", "32"]
