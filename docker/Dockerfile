# Build all Go tools in a disposable stage
FROM golang:1.27-alpine AS go-build
RUN apk add --no-cache gcc git libc-dev libpcap-dev
COPY docker/go.sum docker/go.mod /go/
RUN cd /go && \
    install_go_tool() { \
        for attempt in 1 2 3; do \
            go install -modfile go.mod "$1" && return 0; \
            [ "$attempt" = 3 ] || sleep 5; \
        done; \
        return 1; \
    } && \
    install_go_tool github.com/projectdiscovery/naabu/v2/cmd/naabu && \
    install_go_tool github.com/praetorian-inc/fingerprintx/cmd/fingerprintx && \
    install_go_tool github.com/lc/gau/v2/cmd/gau && \
    install_go_tool github.com/projectdiscovery/subfinder/v2/cmd/subfinder && \
    install_go_tool github.com/projectdiscovery/nuclei/v3/cmd/nuclei && \
    install_go_tool github.com/projectdiscovery/katana/cmd/katana && \
    go install github.com/zouuup/landrun/cmd/landrun@v0.2.0

# Build the Wappalyzer wrapper (used for web technology identification) at image build time:
# while `go run` compiled it at scan time, the sandbox (artemis/sandboxing.py) forbids executing
# binaries that aren't a frozen part of the image, and prebuilding also means no Go toolchain
# is needed at scan time. Note that `go mod download` does not use the in-image /go/go.mod file,
# it uses the artemis/modules/utils/wappalyzer/go.mod file (same path as in repo). Never `go get
# -u` here: upgrades arrive as Dependabot PRs (.github/dependabot.yml), each one reviewable and
# revertible if an upstream release turns out broken.
WORKDIR /
COPY "artemis/modules/utils/wappalyzer/go.mod" "artemis/modules/utils/wappalyzer/go.sum" "artemis/modules/utils/wappalyzer/"
RUN cd artemis/modules/utils/wappalyzer && go mod download
COPY "artemis/modules/utils/wappalyzer/main.go" "artemis/modules/utils/wappalyzer/"
RUN cd artemis/modules/utils/wappalyzer && go build -o /go/bin/wappalyzer .

# Keep it consistent with Python and Linux version in .github/workflows/fix_dependabot_pull_requests.yml
# and with the Python version in .readthedocs.yaml
FROM python:3.15-alpine

COPY --from=go-build /go/bin/ /usr/local/bin/
COPY docker/wait-for-it.sh /wait-for-it.sh
COPY requirements.txt requirements.txt
ARG ADDITIONAL_REQUIREMENTS
# We run a single RUN command to decrease layer size - e.g. the final `apk del .build-deps` will
# remove some apk packages.
# Whois here is important - if we wouldn't install it, we would default to busybox whois,
# having different output making https://pypi.org/project/whoisdomain/ regexes fail.
RUN apk upgrade --no-cache && \
    apk add --no-cache --virtual .build-deps gcc git libc-dev make libffi-dev libpcap-dev postgresql-dev && \
    apk add --no-cache bash libpcap libpq git subversion whois coreutils && \
    git clone --depth 1 https://github.com/rfc-st/humble.git --branch master /humble && \
    git clone --depth 1 https://github.com/CERT-Polska/joomla-scanner.git --branch main /joomla-scanner && \
    git clone --depth 1 https://github.com/Ostorlab/KEV.git --branch main /known-exploited-vulnerabilities && \
    pip install --no-cache-dir -r requirements.txt -r /humble/requirements.txt $ADDITIONAL_REQUIREMENTS && \
    apk del .build-deps && \
    nuclei -update-templates

WORKDIR /opt

COPY "artemis/" "artemis/"
COPY "alembic.ini" "alembic.ini"
COPY "migrations/" "migrations/"
COPY "static/" "static/"
COPY "templates/" "templates/"
COPY "docker/wait-for-dependencies.sh" "/wait-for-dependencies.sh"

# Fail the build when a Nuclei template path configured in Config is missing from the template tree fetched
# above (nuclei -update-templates). Otherwise an upstream rename only shows up as an error line in the logs
# of a scan that runs the rest of the chunk and exits successfully.
RUN DB_CONN_STR=unused POSTGRES_CONN_STR=unused REDIS_CONN_STR=unused python3 -m artemis.nuclei_template_paths

# Warmup the cache. Note that this is done in Docker image build step,
# so that the cache is shared across multiple instances running the same image.
# Warmup implements retry logic and if fetch for any domain fails,
# the whole build also fails.
RUN DB_CONN_STR=unused POSTGRES_CONN_STR=unused REDIS_CONN_STR=unused python3 -m artemis.fallback_api_cache

ENTRYPOINT ["/wait-for-dependencies.sh"]
CMD ["bash", "-c", "alembic upgrade head && uvicorn artemis.main:app --host 0.0.0.0 --port 5000"]
