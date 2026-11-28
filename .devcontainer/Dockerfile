# .devcontainer/Dockerfile
FROM debian:12-slim

ENV DEBIAN_FRONTEND=noninteractive
ENV LANG=C.UTF-8

# ------------------------------------------------------------------
# 1. Core build/runtime deps + RE CLI tools (no radare2 here)
# ------------------------------------------------------------------
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl wget git openssh-client sudo \
    build-essential cmake ninja-build pkg-config \
    python3 python3-pip python3-venv python3-dev \
    libffi-dev libssl-dev libtool \
    binutils file xxd hexedit \
    binwalk foremost patchelf elfutils \
    squashfs-tools lzop lz4 \
    gcc-mipsel-linux-gnu binutils-mipsel-linux-gnu \
    gdb-multiarch \
    gdb strace ltrace \
    qemu-user-static \
    tshark tcpdump nmap netcat-openbsd \
    jq unzip zip tar xz-utils zstd \
    && rm -rf /var/lib/apt/lists/*

# ------------------------------------------------------------------
# 1b. radare2 from upstream .deb files (not in Debian 12 anymore)
# ------------------------------------------------------------------
ARG RADARE2_VERSION=6.0.7
RUN wget -q "https://github.com/radareorg/radare2/releases/download/${RADARE2_VERSION}/radare2_${RADARE2_VERSION}_amd64.deb" \
      -O /tmp/radare2.deb \
    && wget -q "https://github.com/radareorg/radare2/releases/download/${RADARE2_VERSION}/radare2-dev_${RADARE2_VERSION}_amd64.deb" \
      -O /tmp/radare2-dev.deb \
    && dpkg -i /tmp/radare2.deb /tmp/radare2-dev.deb \
    && apt-get update && apt-get install -f -y --no-install-recommends \
    && rm -f /tmp/radare2*.deb \
    && rm -rf /var/lib/apt/lists/*

# ------------------------------------------------------------------
# 2. Ghidra (headless install)
# ------------------------------------------------------------------
# Pin the version — upgrade deliberately, not implicitly
ARG GHIDRA_VERSION=11.3.2
ARG GHIDRA_DATE=20250415
RUN wget -q "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_VERSION}_build/ghidra_${GHIDRA_VERSION}_PUBLIC_${GHIDRA_DATE}.zip" \
      -O /tmp/ghidra.zip \
    && unzip -q /tmp/ghidra.zip -d /opt \
    && mv /opt/ghidra_${GHIDRA_VERSION}_PUBLIC /opt/ghidra \
    && rm /tmp/ghidra.zip
ENV GHIDRA_INSTALL_DIR=/opt/ghidra
ENV PATH="${GHIDRA_INSTALL_DIR}/support:${PATH}"
# ------------------------------------------------------------------
# 2b. JDK 21 (Ghidra 11.3+ requires 21; Debian 12's default-jdk is 17)
# ------------------------------------------------------------------
ARG JDK_VER=21.0.5
ARG JDK_BUILD=11
RUN mkdir -p /opt/jdk-21 \
    && curl -fsSL "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-${JDK_VER}%2B${JDK_BUILD}/OpenJDK21U-jdk_x64_linux_hotspot_${JDK_VER}_${JDK_BUILD}.tar.gz" \
       | tar -xz -C /opt/jdk-21 --strip-components=1 \
    && /opt/jdk-21/bin/java -version
ENV JAVA_HOME=/opt/jdk-21
ENV _JAVA_HOME=/opt/jdk-21
ENV PATH="/opt/jdk-21/bin:${PATH}"

# ------------------------------------------------------------------
# 3. Python RE stack (system-wide venv for agents)
# ------------------------------------------------------------------
RUN python3 -m venv /opt/re-venv \
    && /opt/re-venv/bin/pip install --no-cache-dir --upgrade pip setuptools wheel \
    && /opt/re-venv/bin/pip install --no-cache-dir "bitstring<4.0" "pycparser<3.0" pyvex \
    && /opt/re-venv/bin/pip install --no-cache-dir --no-build-isolation \
       pwntools \
       angr==9.2.137 \
       capstone \
       unicorn \
       keystone-engine \
       ropper \
       lief \
       yara-python \
       r2pipe \
       pyghidra \
       z3-solver \
    && /opt/re-venv/bin/pip uninstall -y pycparser bitstring \
    && /opt/re-venv/bin/pip install --no-cache-dir "pycparser==2.22" "bitstring==3.1.9" \
    && /opt/re-venv/bin/python -c "import pycparser; print(f'pycparser {pycparser.__version__}')" \
    && /opt/re-venv/bin/python -c "import bitstring; print(f'bitstring {bitstring.__version__}')" \
    && /opt/re-venv/bin/pip check
ENV PATH="/opt/re-venv/bin:${PATH}"

# ------------------------------------------------------------------
# 4. Non-root dev user (Artizo's remoteUser will map to this)
# ------------------------------------------------------------------
ARG USERNAME=dev
ARG USER_UID=1000
ARG USER_GID=1000
RUN groupadd --gid $USER_GID $USERNAME \
    && useradd --uid $USER_UID --gid $USER_GID -m -s /bin/bash $USERNAME \
    && echo "$USERNAME ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/$USERNAME \
    && chmod 0440 /etc/sudoers.d/$USERNAME

# Workspace mount point
RUN mkdir -p /workspace && chown $USER_UID:$USER_GID /workspace

USER $USERNAME

# Quick sanity check tools
RUN /opt/ghidra/support/analyzeHeadless 2>&1 | grep -q "analyzeHeadless" \
    && echo "ghidra headless OK"
RUN python3 -c "import angr, pwn; print('RE stack OK')"

WORKDIR /workspace
