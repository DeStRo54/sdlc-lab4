FROM python:3.14-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY task1 ./task1
COPY task3 ./task3
COPY tests ./tests
CMD ["python", "-m", "task3"]
