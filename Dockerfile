FROM python:3.12.11-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

COPY pyproject.toml ./
COPY requirements.lock ./
COPY default.toml ./
COPY cti_triage ./cti_triage
COPY templates ./templates
COPY fixtures ./fixtures

RUN pip install --no-cache-dir -r requirements.lock && \
    pip install --no-cache-dir --no-deps .

RUN useradd --create-home --shell /usr/sbin/nologin appuser && \
    chown -R appuser:appuser /app

USER appuser

EXPOSE 8080

ENTRYPOINT ["cti-triage"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8080"]
