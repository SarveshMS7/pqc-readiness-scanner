FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY scanner.py dashboard.html app.py ./
USER 1000:1000
ENTRYPOINT ["python","app.py","/target","--out","/results"]
