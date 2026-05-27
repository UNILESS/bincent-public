# BinCENT public artifact: code + centrised_db, single self-contained image.
#
# Build via the helper script (creates a temp context that hard-links the DB):
#     ./build_docker.sh [--db /path/to/centrised_db] [--tag bincent-public:latest]
#
# Direct build (requires data/centrised_db/ to already exist in this dir):
#     docker build -t bincent-public:latest .
#
# Run:
#     docker run --rm -v $(pwd):/work bincent-public:latest \
#         bincent.detect /work/binary --output /work/result.json

FROM python:3.10-slim

# lief 0.17.1 wheels on PyPI are statically linked; no extra apt deps needed.
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && rm /tmp/requirements.txt \
 && python -m nltk.downloader -d /usr/local/share/nltk_data words wordnet omw-1.4

# Application code and configs
WORKDIR /opt/bincent
COPY bincent  /opt/bincent/bincent
COPY config   /opt/bincent/config
COPY examples /opt/bincent/examples
COPY README.md requirements.txt LICENSE /opt/bincent/

# Pre-built signature DB (see data/README.md). The build script hard-links the
# centrised_db tree into the build context before invoking docker build.
COPY data/centrised_db /opt/bincent/data/centrised_db

ENV BINCENT_DB=/opt/bincent/data/centrised_db \
    BINCENT_CONFIG=/opt/bincent/config \
    BINCENT_RESULTS=/work/results \
    PYTHONPATH=/opt/bincent \
    PYTHONUNBUFFERED=1

WORKDIR /work

# Default invocation prints detect --help. Pass detection args:
#     docker run ... bincent.detect <args>
ENTRYPOINT ["python3", "-m"]
CMD ["bincent.detect", "--help"]
