# Falla 5: imagen sin usuario sin privilegios (Trivy misconfig)
FROM python:3.12-slim
COPY . /app
RUN pip install -r /app/requirements.txt
CMD ["python", "/app/app.py"]
