FROM python:3.11-slim
# INTENTIONALLY VULNERABLE: runs as root
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV BIND=0.0.0.0 PORT=8080
EXPOSE 8080
CMD ["python", "app.py"]
