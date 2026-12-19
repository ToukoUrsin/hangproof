FROM python:3.12-slim
WORKDIR /app
COPY hangproof/ hangproof/
COPY web/ web/
ENV PYTHONUNBUFFERED=1 PORT=8080
EXPOSE 8080
CMD ["python3", "-m", "web.server"]
