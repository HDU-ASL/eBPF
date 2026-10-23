FROM python:3.12.14-slim-bookworm@sha256:392307d22300de8b5986851a12d9176dfc0fc073e65bf6523ebd7dcbeb23564e
WORKDIR /app
# Binary greenlet wheels link the C++ runtime, absent from some slim bases.
RUN apt-get update && apt-get install -y --no-install-recommends libstdc++6 && rm -rf /var/lib/apt/lists/*
COPY backend/requirements.lock /app/backend/requirements.lock
RUN pip install --no-cache-dir --only-binary=:all: -r backend/requirements.lock && useradd --uid 10001 --create-home hostsec
COPY backend /app/backend
COPY contracts /app/contracts
COPY rules /app/rules
COPY tests/fixtures /app/tests/fixtures
COPY tests/truth /app/tests/truth
COPY deploy/entry.py /app/deploy/entry.py
USER 10001:10001
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
RUN DATABASE_URL=postgresql+psycopg://build-only@localhost/build-only python -c "import greenlet, psycopg, pydantic_core; from backend.app.api.main import app; import backend.app.workers.detector, backend.app.workers.analyzer; assert app.version == '0.1.0'"
ENTRYPOINT ["python", "deploy/entry.py"]
