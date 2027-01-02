"""Static validation tests for Docker sidecar deployment examples (#97)."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_dockerfile_runs_non_root_with_healthcheck() -> None:
    dockerfile = (ROOT / "docker" / "Dockerfile").read_text(encoding="utf-8")
    assert '".[server]"' in dockerfile
    assert "USER docfence" in dockerfile
    assert "HEALTHCHECK" in dockerfile
    assert "/healthz" in dockerfile
    assert '"0.0.0.0"' in dockerfile
    assert '"docfence.server:app"' in dockerfile


def test_docker_compose_example_binds_localhost_only() -> None:
    compose = (ROOT / "docker" / "docker-compose.example.yml").read_text(encoding="utf-8")
    assert '"127.0.0.1:8000:8000"' in compose
    assert "no-new-privileges:true" in compose
    assert "read_only: true" in compose

    server_doc = (ROOT / "docs" / "server.md").read_text(encoding="utf-8")
    assert "docker/Dockerfile" in server_doc
    assert "docker/docker-compose.example.yml" in server_doc
