FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY config.sample.json ctlogger.py pyproject.toml ./
COPY ctlogger/ ctlogger/
COPY scripts/ scripts/

RUN cp config.sample.json config.json \
    && mkdir -p data

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/stats')" || exit 1

CMD ["python", "ctlogger.py", "serve", "--host", "0.0.0.0"]
