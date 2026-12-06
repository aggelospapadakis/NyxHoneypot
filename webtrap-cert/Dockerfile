# Optional Let's Encrypt certificate for webtrap (profile: letsencrypt).
# Production: certbot 5.10.0 from webtrap-cert.service/.timer, webroot
# validation through webtrap's own --acme-dir, deploy hook
# /usr/local/sbin/webtrap-cert-deploy.
FROM certbot/certbot:v5.10.0

COPY webtrap-cert-deploy /usr/local/sbin/webtrap-cert-deploy
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 0755 /usr/local/sbin/webtrap-cert-deploy /usr/local/bin/docker-entrypoint.sh

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
