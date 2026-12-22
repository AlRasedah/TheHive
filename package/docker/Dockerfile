# TheHive (Al-Rasedah fork), built from this source tree. From the repository root, with the
# ScalliGraph submodule checked out:
#   docker build -f package/docker/Dockerfile -t alrasedah-thehive4 .
# To package a server already built with `sbt thehive/stage`, use package/docker/Dockerfile.stage.
#
# TH4-021: the official image ran OpenJDK 8u342 on Debian 11, both past their end of support.
# This one builds and runs on Eclipse Temurin 11 on Ubuntu 24.04 (supported to 2029). Java 11 is
# the newest the bundled Guice 4.2 runs on (its class generation is refused from Java 17 on).

ARG JDK_IMAGE=eclipse-temurin:11-jdk-noble
ARG JRE_IMAGE=eclipse-temurin:11-jre-noble

FROM node:20-bookworm-slim AS node

FROM ${JDK_IMAGE} AS build-env
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm && \
  ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx && \
  apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/* && \
  npm install -g grunt-cli bower && \
  echo '{"allow_root": true}' > /root/.bowerrc
WORKDIR /src
COPY . .
RUN ./sbt clean thehive/stage && \
  mv target/universal/stage /opt/thehive && \
  cp package/docker/entrypoint /opt/thehive/entrypoint

FROM ${JRE_IMAGE}
COPY --from=build-env /opt/thehive /opt/thehive
RUN apt-get update && apt-get upgrade -y && apt-get clean && rm -rf /var/lib/apt/lists/* && \
  (userdel -r ubuntu 2>/dev/null || true) && groupadd -g 1000 thehive && useradd --system --uid 1000 --gid 1000 thehive && \
  mkdir -p /etc/thehive /var/log/thehive /data && \
  cp /opt/thehive/conf/logback.xml /etc/thehive/logback.xml && \
  chown -R root:root /opt/thehive && \
  chmod -R a+rX,go-w /opt/thehive && chmod 755 /opt/thehive/bin/thehive /opt/thehive/bin/migrate /opt/thehive/bin/cloner && \
  touch /var/log/thehive/application.log && \
  chown -R thehive:thehive /var/log/thehive /etc/thehive /data && \
  chmod +x /opt/thehive/entrypoint
USER thehive
EXPOSE 9000
WORKDIR /opt/thehive
ENTRYPOINT ["/opt/thehive/entrypoint"]
