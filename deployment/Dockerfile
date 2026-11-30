FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src
COPY apps ./apps

RUN pip install --no-cache-dir .

EXPOSE 8000

# Listen on the loopback interface only. A published port
# (-p 8000:8000) cannot reach a loopback-only listener inside the
# container; use host networking (Linux) or run the API on the host.
CMD ["uvicorn", "apps.api.main:app", "--host", "127.0.0.1", "--port", "8000"]
