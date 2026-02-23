FROM python:3.11-slim

LABEL maintainer="Fred Zirbel"
LABEL description="SIGIL — Detection-as-Code Dashboard"

WORKDIR /app

# Install system dependencies
RUN apt-get update && \
    apt-get install -y --no-install-recommends gcc && \
    rm -rf /var/lib/apt/lists/*

# Copy project files
COPY pyproject.toml ./
COPY src/ src/
COPY rules/ rules/
COPY config/ config/
COPY sample_logs/ sample_logs/

# Install the package
RUN pip install --no-cache-dir -e .

EXPOSE 8000

CMD ["uvicorn", "sigil.web:app", "--host", "0.0.0.0", "--port", "8000"]
