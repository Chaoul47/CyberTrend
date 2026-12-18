# syntax=docker/dockerfile:1.7
FROM python:3.12-slim

ARG ML=1
ARG STEALTH=0
ARG ARGOS=0
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    HF_HOME=/opt/models/hf ARGOS_PACKAGES_DIR=/opt/models/argos \
    CT_DATA_DIR=/data

WORKDIR /app
COPY requirements.txt requirements-ml.txt requirements-argos.txt ./
RUN --mount=type=cache,target=/root/.cache/pip pip install -r requirements.txt

RUN --mount=type=cache,target=/root/.cache/pip if [ "$ML" = "1" ]; then \
      pip install torch --index-url https://download.pytorch.org/whl/cpu && \
      pip install -r requirements-ml.txt ; fi

RUN --mount=type=cache,target=/root/.cache/pip if [ "$ARGOS" = "1" ]; then pip install -r requirements-argos.txt ; fi

RUN if [ "$STEALTH" = "1" ]; then scrapling install ; fi

COPY scripts/ scripts/
RUN if [ "$ML" = "1" ]; then CT_ARGOS=$ARGOS python scripts/download_models.py ; fi

COPY app/ app/
COPY tests/ tests/

VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/api/status')"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
