# syntax=docker/dockerfile:1
# Application image (ztt-app): every client and service role, selected by ROLE.
# It contains charm because CP-ABE publishers/subscribers need it, not only the authority.
# Python version is pinned here and must match every other image (fairness rule 3).
ARG PYTHON_IMAGE=python:3.12.16-slim-bookworm

# ---------------------------------------------------------------------------
# charm-build: compile PBC and charm-crypto from pinned sources.
# ---------------------------------------------------------------------------
FROM ${PYTHON_IMAGE} AS charm-build

ARG PBC_VERSION=1.0.0
# charm-crypto release v0.63 (commit pinned, not the moving tag)
ARG CHARM_COMMIT=1ff5c05e60b6b19e8d9344620b84bce6c161fe56

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential flex libfl-dev bison libgmp-dev libssl-dev wget ca-certificates git \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /build
RUN wget -q https://crypto.stanford.edu/pbc/files/pbc-${PBC_VERSION}.tar.gz \
 && tar xzf pbc-${PBC_VERSION}.tar.gz \
 && cd pbc-${PBC_VERSION} \
 && ./configure --prefix=/usr/local \
 && make -j"$(nproc)" \
 && make install \
 && ldconfig

RUN python -m venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH

RUN git clone https://github.com/JHUISI/charm.git \
 && cd charm \
 && git checkout ${CHARM_COMMIT} \
 && ./configure.sh \
 && pip install --no-cache-dir .

# ---------------------------------------------------------------------------
# app: runtime image (no compilers).
# ---------------------------------------------------------------------------
FROM ${PYTHON_IMAGE} AS app

RUN apt-get update \
 && apt-get install -y --no-install-recommends libgmp10 libssl3 \
 && rm -rf /var/lib/apt/lists/*

COPY --from=charm-build /usr/local/lib/libpbc* /usr/local/lib/
RUN ldconfig
COPY --from=charm-build /opt/venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY requirements/app.txt /tmp/requirements/app.txt
RUN pip install --no-cache-dir -r /tmp/requirements/app.txt

WORKDIR /app
COPY common/ /app/common/
COPY pki/ /app/pki/
COPY clients/ /app/clients/
COPY keyproviders/ /app/keyproviders/
COPY services/ /app/services/
COPY bench/ /app/bench/

# ---------------------------------------------------------------------------
# test: app + pytest + controller deps + the test tree. CI runs this target.
# ---------------------------------------------------------------------------
FROM app AS test

COPY requirements/test.txt requirements/controller.txt requirements/analysis.txt /tmp/requirements/
RUN pip install --no-cache-dir -r /tmp/requirements/test.txt -r /tmp/requirements/controller.txt -r /tmp/requirements/analysis.txt

COPY controller/ /app/controller/
COPY analysis/ /app/analysis/
COPY pytest.ini docker-compose.yml /app/
COPY tests/ /app/tests/

CMD ["pytest", "-v"]
