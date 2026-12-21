# A simulated device: Linux + the real Claude Code CLI + the fleet agent.
FROM node:24-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates procps && rm -rf /var/lib/apt/lists/*
ARG CLAUDE_CODE_VERSION=2.1.308
RUN npm install -g @anthropic-ai/claude-code@${CLAUDE_CODE_VERSION} && npm cache clean --force
RUN useradd -m dev
USER dev
WORKDIR /home/dev
ENV DISABLE_AUTOUPDATER=1
COPY --chown=dev agent.mjs probe.mjs entrypoint.sh /opt/sim/
ENTRYPOINT ["sh", "/opt/sim/entrypoint.sh"]
