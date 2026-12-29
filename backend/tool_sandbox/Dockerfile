FROM python:3.12-alpine

WORKDIR /app
COPY log_triage.py /app/log_triage.py
USER 65534:65534
ENTRYPOINT ["python", "-I", "/app/log_triage.py"]
