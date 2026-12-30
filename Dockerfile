FROM python:3.11-slim

LABEL maintainer="Fred Zirbel"
LABEL description="SIGIL Detection-as-Code dashboard"

WORKDIR /app

# Copy project files
COPY pyproject.toml README.md ./
COPY src/ src/
COPY rules/ rules/
COPY config/default.yaml config/
COPY sample_logs/ sample_logs/

# Install the package
RUN pip install --no-cache-dir -e .

# The dashboard only reads files, so it doesn't need root
RUN useradd --create-home --uid 10001 sigil
USER sigil

EXPOSE 8000

CMD ["uvicorn", "sigil.web:app", "--host", "0.0.0.0", "--port", "8000"]
