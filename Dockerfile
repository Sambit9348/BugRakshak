# Stage 1: Build Next.js frontend
FROM node:20-alpine AS frontend-builder
WORKDIR /app/frontend

COPY frontend/package.json frontend/package-lock.json* ./
RUN npm install

COPY frontend/ ./
ENV NEXT_PUBLIC_API_URL=/api
RUN npm run build

# Stage 2: Single runtime image (Python FastAPI + Node.js Next.js)
FROM python:3.12-slim
WORKDIR /app

# Install Node.js 20 for Next.js standalone server
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates gnupg \
    && mkdir -p /etc/apt/keyrings \
    && curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key | gpg --dearmor -o /etc/apt/keyrings/nodesource.gpg \
    && echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_20.x nodistro main" > /etc/apt/sources.list.d/nodesource.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends nodejs \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Install backend dependencies
COPY backend/requirements.txt /app/backend/requirements.txt
RUN pip install --no-cache-dir -r /app/backend/requirements.txt

# Copy backend source
COPY backend/ /app/backend/

# Copy Next.js standalone build
COPY --from=frontend-builder /app/frontend/.next/standalone /app/frontend/
COPY --from=frontend-builder /app/frontend/.next/static /app/frontend/.next/static
COPY --from=frontend-builder /app/frontend/public /app/frontend/public

ENV PORT=10000
ENV BACKEND_INTERNAL_URL=http://127.0.0.1:8000
EXPOSE 10000

CMD ["sh", "-c", "cd /app/backend && uvicorn app.main:app --host 127.0.0.1 --port 8000 & cd /app/frontend && HOSTNAME=0.0.0.0 PORT=${PORT:-10000} node server.js"]
