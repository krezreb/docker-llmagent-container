# full, which already has Playwright with headless Chromium and Firefox, plus
# Google Chrome, Playwright's WebKit and Blood Browser. The Makefile builds full
# first.
FROM dev-agent:full

# Both go through Playwright: 'chrome' is Google's own build, from
# dl.google.com, for channel: 'chrome'. Run directly rather than through
# Playwright, it needs --no-sandbox, as the container allows it none of its own.
RUN playwright install --with-deps chrome webkit \
    && chmod -R a+rX /opt/playwright \
    && google-chrome --version \
    && rm -rf /var/lib/apt/lists/*

# Blood Browser (https://github.com/context-dot-dev/blood-browser): the release
# binary, checked against the release's SHA-256 list.
#
# The ADD is what keeps it current: docker fetches the URL on every build, so
# the layers below are rebuilt when, and only when, a new release changes it.
ADD https://github.com/context-dot-dev/blood-browser/releases/latest/download/SHA256SUMS /tmp/blood-browser/SHA256SUMS

RUN cd /tmp/blood-browser \
    && case "$(uname -m)" in \
         x86_64) asset=blood-browser-linux-x64 ;; \
         aarch64) asset=blood-browser-linux-arm64 ;; \
         *) echo "no blood-browser release for $(uname -m)" >&2; exit 1 ;; \
       esac \
    && curl -fsSLO "https://github.com/context-dot-dev/blood-browser/releases/latest/download/$asset.gz" \
    && sha256sum -c --ignore-missing SHA256SUMS \
    && gunzip "$asset.gz" \
    && install -D -m755 "$asset" /usr/local/lib/blood-browser/blood-browser \
    && rm -rf /tmp/blood-browser

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        fonts-dejavu-core fonts-liberation fonts-noto-color-emoji \
    && rm -rf /var/lib/apt/lists/*

# The root filesystem is read-only, so an update could never be installed.
ENV BLOOD_BROWSER_NO_UPDATE_NOTIFIER=1

# Blood Browser reads neither HTTPS_PROXY nor NO_PROXY, so under
# 'dev-agent --proxy' this passes them as flags, to the commands that have one:
# the one-shot page commands, and the CDP and WebDriver servers. 'mcp', 'run',
# 'agent' and the plain 'serve' HTTP API have none, and so no network there.
COPY --chmod=755 <<'EOF' /usr/local/bin/blood-browser
#!/bin/sh
real=/usr/local/lib/blood-browser/blood-browser
[ -n "$HTTPS_PROXY" ] || exec "$real" "$@"

# A proxy given on the command line wins.
for arg in "$@"; do
    case $arg in
        --proxy|--proxy=*|--proxy-server*|--no-proxy-server) exec "$real" "$@" ;;
    esac
done

case ${1-} in
    render|screenshot|markdown|html|text|links|metadata|extract|tables|evaluate|eval|pdf)
        command=$1
        shift
        exec "$real" "$command" --proxy "$HTTPS_PROXY" --no-proxy "$NO_PROXY" "$@"
        ;;
    serve)
        for arg in "$@"; do
            case $arg in
                --cdp|--webdriver)
                    exec "$real" "$@" "--proxy-server=$HTTPS_PROXY" "--proxy-bypass-list=$NO_PROXY"
                    ;;
            esac
        done
        ;;
esac
exec "$real" "$@"
EOF
