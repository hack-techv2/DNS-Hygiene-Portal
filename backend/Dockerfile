# Backend Dockerfile
FROM python:3.10-slim

# Set working directory to parent
WORKDIR /

# Install system dependencies
RUN apt-get update && apt-get install -y \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements first for better caching
COPY backend/requirements.txt /backend/requirements.txt

# Install Python dependencies
RUN pip install --no-cache-dir -r /backend/requirements.txt

# Copy subfinder binary from root context into container
COPY subfinder /usr/local/bin/subfinder

# Make subfinder executable
RUN chmod +x /usr/local/bin/subfinder

# Copy backend code as a package
COPY backend /backend/

# Set Python path
ENV PYTHONPATH=/

# Expose port
EXPOSE 8000

# Run the application using module notation
CMD ["uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000"]

