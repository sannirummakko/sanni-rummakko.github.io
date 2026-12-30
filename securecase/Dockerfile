FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --create-home --uid 10001 securecase && mkdir /data && chown securecase:securecase /data
COPY securecase ./securecase
USER securecase
ENV SECURECASE_DATABASE=/data/securecase.sqlite PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
EXPOSE 8001
CMD ["flask","--app","securecase","run","--host=0.0.0.0","--port=8001"]
