FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app

WORKDIR /app

RUN useradd --create-home --uid 1000 battleworld

COPY targets/vuln_shop_api/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

COPY mcp_server /app/mcp_server
COPY targets /app/targets

RUN mkdir -p /app/targets/vuln_shop_api/data/uploads \
    && chown -R battleworld:battleworld /app

USER battleworld

EXPOSE 8000 8001

HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=5 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"

CMD ["uvicorn", "targets.vuln_shop_api.app.main:app", "--host", "0.0.0.0", "--port", "8000"]
