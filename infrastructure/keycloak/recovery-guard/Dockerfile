# Disposable development/CI candidate; no production image or dependency credentials.
FROM maven:3.9.11-eclipse-temurin-21 AS builder
WORKDIR /src
COPY infrastructure/keycloak/recovery-guard/pom.xml ./pom.xml
COPY infrastructure/keycloak/recovery-guard/src ./src
RUN mvn --batch-mode --no-transfer-progress -DskipTests package

FROM quay.io/keycloak/keycloak:26.8.3
COPY --from=builder --chown=1000:0 /src/target/shift-recovery-guard-0.1.0.jar /opt/keycloak/providers/shift-recovery-guard.jar
RUN /opt/keycloak/bin/kc.sh build --db=postgres
