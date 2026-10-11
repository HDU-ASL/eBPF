FROM python:3.12.14-slim-bookworm
WORKDIR /app
COPY backend/requirements.lock /app/backend/requirements.lock
RUN pip install --no-cache-dir -r backend/requirements.lock && useradd --uid 10001 --create-home hostsec
COPY backend /app/backend
COPY contracts /app/contracts
COPY rules /app/rules
COPY tests/fixtures /app/tests/fixtures
COPY tests/truth /app/tests/truth
COPY deploy/entry.py /app/deploy/entry.py
USER 10001:10001
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
ENTRYPOINT ["python", "deploy/entry.py"]
