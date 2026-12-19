FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    APP_ENV=production \
    HOST=0.0.0.0 \
    PORT=8000

WORKDIR /app

RUN groupadd --system app && useradd --system --gid app --home-dir /app app
COPY requirements.txt ./requirements.txt
RUN python -m pip install --upgrade "pip>=26.2,<27" && pip install -r requirements.txt
COPY app ./app
COPY run.py ./run.py
COPY alembic.ini ./alembic.ini
COPY migrations ./migrations

USER app
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import os, urllib.request as u; u.urlopen('http://127.0.0.1:%s%s/health' % (os.environ.get('PORT', '8000'), os.environ.get('API_V1_PREFIX', '/api/v1')), timeout=3)" || exit 1
CMD ["python", "run.py"]
