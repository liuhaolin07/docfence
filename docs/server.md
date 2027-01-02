# DocFence Local Workbench & HTTP server (optional)

The core package has no server dependencies. Install the extra and launch the
local visual X-Ray workbench (`docfence ui`) or run the HTTP sidecar directly:

```bash
pip install "docfence[server]"
docfence ui --host 127.0.0.1 --port 8000
# Or API-only:
uvicorn docfence.server:app --host 127.0.0.1 --port 8000
```

## Workbench Features (`GET /`)

- Drag-and-drop local PDF (and all 40 supported extensions, max 10 MiB).
- Side-by-side **Human View vs. DocFence X-Ray** pages.
- Click any alert to jump to its page and highlight the exact region.
- Raw vs. sanitized text diff view (removed payloads highlighted).
- One-click downloads: clean `.txt`, JSON report, SARIF 2.1.0, and HTML report.
- **3 built-in zero-upload demos**: Resume PDF (white text + occlusion + dark banner), Paper PDF (OCR + tiny/off-page), and HTML/DOM + Unicode Tag (preserving emoji ZWJ).

## Endpoints

- `GET /` — serves the local visual workbench UI.
- `GET /api/demos` — lists built-in zero-upload demos.
- `POST /api/demo/{demo_id}` — scans a generated demo document and returns UI payload.
- `POST /api/scan-ui` — multipart upload returning page images, normalized bboxes, diff, and downloadable reports.
- `GET /healthz` — returns `{"status": "ok", "version": ...}`.
- `POST /scan` — multipart upload with a `file` field; returns the scan
  report as JSON (including `sanitized_text`). Add `?output=sarif` for SARIF 2.1.0.

```bash
curl -F file=@document.html http://127.0.0.1:8000/scan
curl -F file=@document.pdf "http://127.0.0.1:8000/scan?output=sarif"
```

## Safety limits

- Uploads are capped at 10 MiB by default (`create_app(max_bytes=...)`);
  larger requests get HTTP 413, empty files HTTP 400.
- The client-supplied filename is never used as a path — only a sanitized
  extension is kept for format detection, so path traversal is impossible.
- Uploads are written to a temporary file that is always deleted after the
  scan, including on error.
- Bind to localhost or put the service behind your own auth/reverse proxy;
  it intentionally ships without authentication.

## Container deployment (Docker / Compose)

A hardened, non-root example container definition lives at
[`docker/Dockerfile`](../docker/Dockerfile), paired with
[`docker/docker-compose.example.yml`](../docker/docker-compose.example.yml):

```bash
docker compose -f docker/docker-compose.example.yml up --build
```

The container listens on `0.0.0.0:8000` inside the isolated network namespace,
runs as non-root user `docfence` (UID `10001`), checks `/healthz`, and the
Compose example binds the host port strictly to `127.0.0.1:8000:8000` with a
read-only root filesystem (`/tmp` mounted `noexec,nosuid`) and dropped Linux
capabilities. Always front the sidecar with an authenticated TLS reverse proxy
before exposing it outside localhost.
