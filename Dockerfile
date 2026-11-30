FROM python:3.13-slim

WORKDIR /app

COPY pyproject.toml README.md ./
COPY rivet/ rivet/
COPY hooks/ hooks/
COPY examples/ examples/

RUN pip install --no-cache-dir .

COPY examples/hook-wiring.json hook-wiring.json
COPY examples/sample-auth-matrix.json authority-matrix.json

RUN mkdir -p /app/audit /app/.rivet
RUN rivet baseline

EXPOSE 18790

ENV RIVET_ADMIN_TOKEN=""

CMD ["rivet", "serve", "--port", "18790"]
