# Для начала мониторинга новых TLS/SSL сертификатов
## Запуск контейнера с сервером CertStream
```bash
docker run -d -p 8080:8080 --name certstream-local 0rickyy0/certstream-server-go:latest
```
Для запуска с доступом к правильному web-сокету

