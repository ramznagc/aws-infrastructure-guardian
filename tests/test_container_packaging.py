from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_docker_image_uses_runtime_dependencies_and_module_entrypoint():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")

    assert "python:3.12-slim" in dockerfile
    assert "requirements-runtime.txt" in dockerfile
    assert 'CMD ["python", "-m", "src.guardian"]' in dockerfile
    assert "USER guardian" in dockerfile
    assert "COPY --chown=guardian:guardian src/ ./src/" in dockerfile
    assert "COPY . ." not in dockerfile


def test_runtime_dependencies_do_not_include_test_runner():
    requirements = (
        ROOT / "requirements-runtime.txt"
    ).read_text(encoding="utf-8").splitlines()

    assert "boto3" in requirements
    assert not any(line.strip().startswith("pytest") for line in requirements)


def test_dockerignore_excludes_credentials_tests_and_local_state():
    dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8")

    for excluded in (
        ".aws/",
        "**/.aws/",
        ".env",
        ".env.*",
        "*.pem",
        "*.key",
        "*tfstate*",
        "tests/",
        "terraform/",
    ):
        assert excluded in dockerignore
