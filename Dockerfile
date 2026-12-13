FROM eclipse-temurin:21-jdk-jammy AS build

WORKDIR /build

COPY gradlew build.gradle settings.gradle ./
COPY gradle/ gradle/
COPY src/ src/

RUN chmod +x gradlew \
    && ./gradlew --no-daemon test bootJar \
    && cp build/libs/aleph-t08-0.1.0-SNAPSHOT.jar /build/app.jar

FROM eclipse-temurin:21-jre-jammy AS runtime

RUN groupadd --system --gid 10001 aleph \
    && useradd --system --uid 10001 --gid aleph --no-create-home aleph

WORKDIR /app

COPY --from=build --chown=10001:10001 /build/app.jar /app/app.jar

USER 10001:10001

ENV PORT=10000 \
    SERVER_ADDRESS=0.0.0.0 \
    SESSION_COOKIE_SECURE=true \
    EXPECTED_DATABASE=neondb \
    EXPECTED_DB_ROLE=passkey_app

EXPOSE 10000

CMD ["sh", "-c", "set -eu; export WEBAUTHN_RP_ID=\"${RENDER_EXTERNAL_HOSTNAME:?Missing Render hostname}\"; export WEBAUTHN_ORIGIN=\"${RENDER_EXTERNAL_URL:?Missing Render URL}\"; exec java -XX:MaxRAMPercentage=45.0 -XX:ActiveProcessorCount=2 -XX:+ExitOnOutOfMemoryError -jar /app/app.jar"]
