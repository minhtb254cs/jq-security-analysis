# Analysis environment for "Static and Dynamic Security Analysis of jq"
FROM aflplusplus/aflplusplus:latest

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        git autoconf automake libtool make bison flex pkg-config \
        libonig-dev cppcheck valgrind zzuf gdb python3-pip unzip wget \
        clang-tools lcov jq bc \
    && rm -rf /var/lib/apt/lists/*

# Radamsa (black-box mutational fuzzer)
RUN (apt-get update && apt-get install -y --no-install-recommends radamsa curl) \
    || (apt-get install -y curl && git clone --depth 1 https://gitlab.com/akihe/radamsa.git /opt/radamsa \
        && make -C /opt/radamsa && make -C /opt/radamsa install) \
    || echo "radamsa unavailable"

# Flawfinder + Semgrep (lexical / rule-based static analysis)
RUN pip3 install --break-system-packages flawfinder semgrep || pip3 install flawfinder semgrep

# ESBMC 8.8.0 (bounded model checking). Shipped as a self-contained binary in the
# v8.8 release zip (bundles the SMT solvers); pinned for reproducibility.
RUN wget -q https://github.com/esbmc/esbmc/releases/download/v8.8/esbmc-linux.zip -O /tmp/esbmc.zip \
    && unzip -q /tmp/esbmc.zip -d /opt/esbmc \
    && ln -sf /opt/esbmc/release/bin/esbmc /usr/local/bin/esbmc \
    && chmod +x /opt/esbmc/release/bin/esbmc \
    && rm /tmp/esbmc.zip \
    && esbmc --version

# jq sources: several releases for CVE / regression comparison
RUN git clone https://github.com/jqlang/jq.git /src/jq-git
WORKDIR /src
