# sga-api-gateway

Gateway independiente con Spring Cloud Gateway 2026.0 y Spring Boot 4.2.0. Enruta APIs versionadas a los servicios por URL de entorno.

- Enruta `/v1/identity/**`, `/v1/people/**` y `/v1/academic/**` a sus servicios privados.
- Antes de reenviar `/v1/people/**`, valida la cookie de sesión con Identity, elimina cualquier rol provisto por el cliente y propaga el rol institucional verificado.
- Comparte `SERVICE_API_TOKEN` únicamente entre servicios dentro de la red privada de Docker.
- Health checks en `/health/live` y `/health/ready`.

