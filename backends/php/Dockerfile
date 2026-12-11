# The PHP backend: PHP's built-in web server and the webhook worker (bin/serve).
# Build from the repository root: docker build -f backends/php/Dockerfile .
FROM php:8.6-cli-bookworm

# pkill, for bin/serve to stop the built-in server's workers
RUN apt-get update && apt-get install -y --no-install-recommends procps && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY backends/php/ /app/
RUN rm -rf /app/data

ENV PORT=8080 DATA_DIR=/data
EXPOSE 8080
CMD ["/app/bin/serve"]
