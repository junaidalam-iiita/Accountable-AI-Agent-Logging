# Reproduction image: pins the Rust toolchain, Python packages, the AgentDojo
# commit and ProVerif used for the results in results/.
# Build:  docker build -t agent-audit .        Run:  docker run --rm -it agent-audit
# The toolchain and package versions are the ones used for the paper's numbers.
FROM rust:1.97.0-trixie

RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 python3-pip python3-venv git netcat-openbsd opam \
    && rm -rf /var/lib/apt/lists/*

# AgentDojo at the commit the corpus was taken from
RUN git clone https://github.com/ethz-spylab/agentdojo /opt/agentdojo \
    && git -C /opt/agentdojo checkout 089ed468cf3ed0322acc66b0211f26d9d90dbf60
RUN python3 -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir \
        -e /opt/agentdojo mcp==1.30.0 scipy==1.18.1 httpx==0.29.0 uvicorn==0.54.0 \
        starlette==1.7.0 pydantic==2.13.5
ENV PATH=/opt/venv/bin:$PATH

WORKDIR /artifact
COPY . /artifact
RUN cargo build --release --locked && cargo test --release --locked

# ProVerif 2.05 for the symbolic models (proverif/run.sh)
RUN opam init -y --disable-sandboxing --compiler=4.14.2 && opam install -y proverif.2.05
CMD ["bash"]
