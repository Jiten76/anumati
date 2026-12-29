# One image for the region decider, its log keepers, the revocation authority and the payment audit.
# The base is Python 3.13, pinned by digest; the versions installed are those in constraints.txt.
ARG PYTHON_IMAGE=python@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534
FROM ${PYTHON_IMAGE}
WORKDIR /app
COPY pyproject.toml constraints.txt README.md LICENSE ./
COPY src ./src
COPY frozen ./frozen
# the public key the audit checks proofs against
COPY keys ./keys
RUN pip install --no-cache-dir -c constraints.txt -e . \
 && useradd -r -u 10004 anumati && mkdir -p /data && chown anumati /data
USER anumati
EXPOSE 8095 8096 8097 8098 8099
CMD ["python", "-m", "anumati.decider", "--help"]
