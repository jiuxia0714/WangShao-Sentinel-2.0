FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    WANGSAO_BIND_HOST=0.0.0.0 \
    WANGSAO_BIND_PORT=5000

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN useradd -m -u 10001 wangsao && chown -R wangsao:wangsao /app
USER wangsao

EXPOSE 5000

CMD ["python", "app.py"]
