# DELIBERATE FLAWS for the pipeline demo -- see docs/findings.md:
#   * full-fat base image (large attack surface, many OS packages)
#   * no USER instruction, so the service runs as root
#   * no HEALTHCHECK
FROM python:3.13

WORKDIR /app
COPY . .
RUN pip install -r requirements.txt

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
