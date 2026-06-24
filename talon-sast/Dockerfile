# talon-sast container image
#
# INTENDED BUILD COMMAND (run from repo root):
#   docker build -t talon-sast:dev -f talon-sast/Dockerfile .
#
# INTENDED RUN COMMAND:
#   docker run --rm talon-sast:dev --help
#   docker run --rm -e ANTHROPIC_API_KEY="$ANTHROPIC_API_KEY" talon-sast:dev --repo /workspace
#
# Build context is the repo root so that both talon-sast/ and skills/ are accessible.

FROM node:20-bookworm-slim

# Install system dependencies:
#   python3, python3-pip  — runtime and package management
#   git                   — required by engine for diff/blame operations
#   ripgrep (rg)          — fast code search used by the hunt engine
#   jq                    — JSON processing helper used in scripts
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        python3 \
        python3-pip \
        git \
        ripgrep \
        jq \
    && rm -rf /var/lib/apt/lists/*

# Install the claude CLI via npm (this is why we use node:20-bookworm-slim as base)
RUN npm install -g @anthropic-ai/claude-code

# Set working directory so that `python3 -m engine.cli` resolves the engine package
WORKDIR /app

# Copy requirements first for better layer caching
COPY talon-sast/requirements.txt ./requirements.txt

# Install Python dependencies.
# Debian bookworm ships a PEP 668-compliant system Python that blocks `pip install`
# without --break-system-packages (the system pip is not in a venv).  We use the flag
# here rather than creating a venv to keep the image simple and the PATH clean.
RUN pip install --break-system-packages --no-cache-dir -r requirements.txt

# Copy the talon-sast package tree (engine/ is directly importable from WORKDIR /app)
COPY talon-sast/ ./

# Copy the skills/ directory (hunt-* skill knowledge used at runtime by the engine)
COPY skills/ ./skills/

# Entrypoint: python3 -m engine.cli so `docker run talon-sast:dev <args>` passes args through
ENTRYPOINT ["python3", "-m", "engine.cli"]
