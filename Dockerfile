FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DJANGO_DEBUG=false \
    DJANGO_ALLOWED_HOSTS=localhost,127.0.0.1

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY agentguard ./agentguard
COPY guardsite ./guardsite
COPY console ./console
COPY examples ./examples
COPY bench ./bench
COPY manage.py ./

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir ".[django]" \
    && useradd --create-home --shell /bin/bash agentguard \
    && mkdir -p /app/data \
    && chown -R agentguard:agentguard /app

USER agentguard
EXPOSE 8000

CMD ["sh", "-c", "python manage.py migrate --noinput && python manage.py runserver 0.0.0.0:8000"]
