# Two targets from one file.
#   docker build -t aws-account-audit .                      -> the audit tool (no dev dependencies)
#   docker build --target test -t aws-account-audit:test .   -> the test suite, everything mocked
FROM python:3.12.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_CONSTRAINT=/app/constraints.txt

RUN useradd --create-home --uid 1000 app
WORKDIR /app

COPY pyproject.toml constraints.txt README.md LICENSE ./
COPY src ./src
RUN pip install .

USER app
ENTRYPOINT ["aws-audit"]
CMD ["--help"]

FROM runtime AS test
USER root
RUN pip install ".[dev]"
COPY tests ./tests
COPY examples ./examples
RUN chown -R app:app /app
USER app
ENTRYPOINT []
CMD ["pytest"]
