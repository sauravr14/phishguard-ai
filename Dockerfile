FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app/ ./app/
COPY run.py .
RUN useradd -m -u 10001 phishguard && mkdir -p /data && chown phishguard:phishguard /data
USER phishguard
ENV PHISHGUARD_DB=/data/phishguard.db
EXPOSE 8000
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
