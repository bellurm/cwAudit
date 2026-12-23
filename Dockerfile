# One-time build only: this base image must already exist in the local image store.
# No apt/pip/registry/API requests are made by the application or by RUN instructions.
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONNOUSERSITE=1

WORKDIR /app
# Copy only the intended application and fictional demo data, never host logs.
COPY secure_io.py log_parser.py anomaly_detector.py audit_log.py linux_audit.sh /app/
COPY docker_audit.py report_generator.py main.py test_system.py /app/
COPY samples/ssh.log samples/nginx.log samples/api.jsonl /app/samples/
COPY samples/docker/hardened.json samples/docker/misconfigured.json /app/samples/docker/
COPY policies/anomaly_policy.json /app/policies/

# Immutable application files readable by a non-root runtime UID.
RUN chmod 0555 /app /app/samples /app/samples/docker /app/policies && \
    chmod 0444 /app/*.py /app/linux_audit.sh /app/samples/*.log \
      /app/samples/*.jsonl /app/samples/docker/*.json /app/policies/*.json

USER 10001:10001
ENTRYPOINT ["python3", "-B", "/app/main.py"]
CMD ["audit", "--demo", "--output-root", "/tmp/reports"]
