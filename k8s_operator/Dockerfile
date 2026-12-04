# Operator image for agent-hunter 0.5.0.
#
# python:3.12-slim. The agenthunter package is installed from the
# repo (same as the main Dockerfile); the operator code is copied in
# as plain files under /app/operator — it is NOT part of the installed
# distribution, so the entrypoint runs it from the working directory.
# Only controller + crds are copied: k8s_operator/tests-stub/ (the mock
# API server used by the smoke test) is intentionally NOT shipped.
# Entrypoint is the launcher script (see k8s_operator/run_controller.py):
# this package shares its name with the stdlib `operator` module, and
# the launcher drops a pre-loaded stdlib module from sys.modules
# before importing the controller.
FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY k8s_operator/__init__.py ./k8s_operator/__init__.py
COPY k8s_operator/controller ./k8s_operator/controller
COPY k8s_operator/run_controller.py ./k8s_operator/run_controller.py
COPY k8s_operator/crds ./k8s_operator/crds
RUN pip install --no-cache-dir .
ENTRYPOINT ["python", "/app/k8s_operator/run_controller.py"]
CMD ["--namespace", "agent-hunter"]
