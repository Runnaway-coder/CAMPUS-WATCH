FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /srv/campuswatch
RUN groupadd --system campuswatch && useradd --system --gid campuswatch --home-dir /srv/campuswatch campuswatch
COPY requirements-prod.lock ./requirements-prod.lock
RUN pip install --no-cache-dir --require-hashes -r requirements-prod.lock
COPY app ./app
RUN mkdir -p /data && chown -R campuswatch:campuswatch /srv/campuswatch /data
USER campuswatch
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)" || exit 1
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
