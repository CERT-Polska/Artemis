FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    apache2 git libapache2-mod-svn ssl-cert subversion && \
    a2enmod cgid dav_svn ssl && a2ensite default-ssl

RUN mkdir -p /srv/git /srv/svn && \
    git init --bare /srv/git/public.git && \
    git -C /srv/git/public.git config http.getanyfile false && \
    git init --bare /srv/git/private.git && chown -R www-data:www-data /srv/git && \
    svnadmin create /srv/svn/public && svnadmin create /srv/svn/private

COPY vcs.conf /etc/apache2/conf-enabled/vcs.conf
CMD ["apachectl", "-D", "FOREGROUND"]
