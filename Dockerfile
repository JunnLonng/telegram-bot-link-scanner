FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Run as an unprivileged user. It owns tools/ so the bot can rewrite the
# whitelist and append to the local blacklist at runtime.
RUN useradd --create-home --uid 10001 bot \
    && chown -R bot:bot /app/tools
USER bot

# Secrets come from the environment at run time, e.g. `docker run --env-file .env ...`.
CMD ["python", "main.py"]
