FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN useradd -r app
USER app
EXPOSE 8000
CMD ["sh", "-c", "alembic upgrade head && uvicorn --factory shadowchain.app:from_env --host 0.0.0.0 --port 8000"]
