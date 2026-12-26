FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    nginx \
    openssh-server \
    cron \
    curl \
    rsyslog \
    procps \
    gcc \
    libc6-dev \
    python3 \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/sshd /var/www/html /etc/cron.d /etc/systemd/system /root/.ssh /var/log/nginx

COPY run_lab.sh /usr/local/bin/run_lab.sh
RUN chmod +x /usr/local/bin/run_lab.sh

ENTRYPOINT ["/usr/local/bin/run_lab.sh"]
