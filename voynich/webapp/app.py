"""
app.py — Flask routes for the workbench GUI.
"""

from __future__ import annotations

import functools
import json
import pathlib
import threading

from flask import Flask, Response, jsonify, render_template, request

from .. import corpus
from ..pipeline import DEFAULT_CONFIG
from .runs import RunManager
from .local import LocalBoundary, MAX_EXPERIMENT_BYTES


def create_app(*, host: str = "127.0.0.1", port: int | None = 5000,
               capability: str | None = None, backend_lease=None) -> Flask:
    app = Flask(__name__)
    boundary = LocalBoundary(host, port, capability)
    boundary.install(app)
    if backend_lease is not None:
        @app.before_request
        def require_current_backend():
            try:
                backend_lease.check_current()
            except Exception:
                boundary.close()
                return jsonify(error="the backend release is no longer authorized"), 503
    manager = RunManager()
    app.extensions["voynich.run_manager"] = manager
    download_state = {"status": "idle", "error": None}
    download_lock = threading.Lock()
    transfer_gate = threading.BoundedSemaphore(1)

    def _object_body():
        def pairs(items):
            value = {}
            for key, item in items:
                if key in value:
                    raise ValueError("duplicate JSON field")
                value[key] = item
            return value
        def invalid_constant(_value):
            raise ValueError("non-finite JSON number")
        value = json.loads(request.get_data(), object_pairs_hook=pairs,
                           parse_constant=invalid_constant)
        if not isinstance(value, dict):
            raise ValueError("request must be a JSON object")
        return value

    def one_transfer(function):
        @functools.wraps(function)
        def wrapped(*args, **kwargs):
            if not transfer_gate.acquire(blocking=False):
                return jsonify(error="an experiment or corpus transfer is already active"), 429
            held = True
            try:
                result = function(*args, **kwargs)
                if isinstance(result, Response) and result.mimetype == "application/zip":
                    result.call_on_close(transfer_gate.release)
                    held = False
                return result
            finally:
                if held:
                    transfer_gate.release()
        return wrapped

    @app.errorhandler(ValueError)
    @app.errorhandler(TypeError)
    def invalid_request(error):
        return jsonify(error=str(error)), 400

    @app.errorhandler(KeyError)
    @app.errorhandler(FileNotFoundError)
    def missing_record(_error):
        return jsonify(error="the selected local record is unavailable"), 404

    @app.errorhandler(PermissionError)
    def denied_operation(_error):
        return jsonify(error="current custody does not authorize this operation"), 403

    @app.errorhandler(RuntimeError)
    def unavailable_operation(error):
        return jsonify(error=str(error)), 409

    @app.get("/")
    def index():
        return render_template(
            "index.html",
            sections=corpus.SECTIONS,
            catalog=corpus.reference_catalog(),
            n_references=len(corpus.REFERENCE_SOURCES),
            defaults=DEFAULT_CONFIG,
        )

    # ---- data -----------------------------------------------------------

    @app.get("/api/data/status")
    def data_status():
        status = corpus.data_status()
        with download_lock:
            status["download"] = dict(download_state)
        return jsonify(status)

    @app.post("/api/data/download")
    def data_download():
        with download_lock:
            if download_state["status"] == "running":
                return jsonify({"ok": True, "already": True})
            download_state["status"] = "running"
            download_state["error"] = None

        def work():
            try:
                result = corpus.ensure_all(force=True)
                with download_lock:
                    errors = result.get("errors", {})
                    download_state["status"] = "error" if errors else "done"
                    download_state["error"] = "; ".join(f"{key}: {value}" for key, value in errors.items()) or None
            except Exception as exc:
                with download_lock:
                    download_state["status"] = "error"
                    download_state["error"] = str(exc)

        threading.Thread(target=work, daemon=True).start()
        return jsonify({"ok": True})

    @app.post("/api/data/<key>/select")
    @one_transfer
    def select_dataset(key: str):
        body = _object_body()
        if set(body) - {"version_id", "authoritative", "attestation_path"}:
            raise ValueError("unknown corpus selection field")
        version = body.get("version_id")
        authoritative = body.get("authoritative", False)
        packet = body.get("attestation_path")
        if not isinstance(version, str) or not isinstance(authoritative, bool):
            raise ValueError("invalid corpus version selection")
        if packet is not None and not isinstance(packet, str):
            raise ValueError("authority packet path must be text")
        return jsonify(corpus.select_dataset_version(
            key, version, authoritative=authoritative,
            attestation_path=pathlib.Path(packet) if packet else None,
        ))

    @app.post("/api/data/import")
    @one_transfer
    def import_dataset():
        if request.mimetype != "multipart/form-data":
            return jsonify(error="private corpus import requires a multipart upload"), 415
        key = request.form.get("key", "")
        plan = json.loads(request.form.get("custody_plan", "{}"))
        if not isinstance(plan, dict):
            raise ValueError("private corpus custody plan must be an object")
        uploads = request.files.getlist("sources")
        if not 1 <= len(uploads) <= 16:
            raise ValueError("select between 1 and 16 source files")
        sources = []
        total = 0
        for upload in uploads:
            data = upload.stream.read(32 * 1024 * 1024 + 1)
            total += len(data)
            if len(data) > 32 * 1024 * 1024 or total > MAX_EXPERIMENT_BYTES:
                raise ValueError("private corpus source exceeds the byte limit")
            name = (upload.filename or "source").replace("\\", "/").rsplit("/", 1)[-1]
            sources.append((name, data))
        identity = corpus.import_dataset_bytes(
            key, sources, select=False,
            already_normalized=request.form.get("already_normalized") == "true",
            custody_plan=plan,
        )
        return jsonify(identity), 201

    # ---- runs -----------------------------------------------------------

    @app.get("/api/runs")
    def list_runs():
        return jsonify(manager.list_runs())

    @app.post("/api/runs")
    def start_run():
        body = _object_body()
        if not isinstance(body, dict):
            return jsonify(error="run request must be a JSON object"), 400
        kind = body.get("kind", "solve")
        config = body.get("config", {})
        try:
            config = _clean_config(kind, config)
        except (ValueError, TypeError) as exc:
            return jsonify({"error": str(exc)}), 400
        missing = _missing_data(kind, config)
        if missing:
            return jsonify({
                "error": "Missing data for this run: "
                + ", ".join(missing)
                + " — download it from the Data tab."
            }), 409
        if kind == "solve":
            run_id = manager.start_solve(config)
        elif kind == "benchmark":
            run_id = manager.start_benchmark(config)
        elif kind == "sweep":
            run_id = manager.start_sweep(config)
        elif kind == "diagnostics":
            run_id = manager.start_diagnostics(config)
        else:
            return jsonify({"error": f"unknown run kind: {kind}"}), 400
        return jsonify({"id": run_id}), 201

    @app.get("/api/runs/<int:run_id>")
    def get_run(run_id: int):
        run = manager.get(run_id)
        if run is None:
            return jsonify({"error": "no such run"}), 404
        return jsonify(run)

    @app.post("/api/runs/<int:run_id>/stop")
    def stop_run(run_id: int):
        return jsonify({"ok": manager.stop(run_id)})

    @app.get("/api/runs/<int:run_id>/export")
    @one_transfer
    def export_run(run_id: int):
        data = manager.export_run(run_id)
        if len(data) > MAX_EXPERIMENT_BYTES:
            raise ValueError("experiment export exceeds the byte limit")
        response = Response(data, mimetype="application/zip")
        response.headers["Content-Disposition"] = f'attachment; filename="voynich-run-{run_id}.zip"'
        return response

    @app.post("/api/runs/restore")
    @one_transfer
    def restore_run():
        if request.mimetype not in ("application/zip", "application/octet-stream"):
            return jsonify(error="restore requires original experiment archive bytes"), 415
        return jsonify(manager.restore_run(request.get_data(cache=False))), 201

    @app.post("/api/runs/<int:run_id>/finalize")
    @one_transfer
    def finalize_run(run_id: int):
        if request.content_length:
            raise ValueError("finalization does not accept caller-selected authority")
        return jsonify(manager.finalize_run(run_id))

    @app.post("/api/runs/<int:run_id>/archive")
    @one_transfer
    def archive_run(run_id: int):
        return jsonify(manager.archive_run(run_id, _object_body()))

    @app.post("/api/runs/restore-archive")
    @one_transfer
    def restore_archive():
        return jsonify(manager.restore_archive(_object_body())), 201

    return app


def _missing_data(kind: str, cfg: dict) -> list[str]:
    """Names of the data files THIS run needs that are absent.  A run
    against one reference must not be blocked because an unrelated
    corpus failed to download."""
    missing = []
    if kind in ("solve", "sweep", "diagnostics") and not corpus.voynich_path().exists():
        missing.append("Voynich transcription")
    if kind in ("solve", "benchmark"):
        refs = [cfg["reference"]]
    elif kind == "sweep":
        refs = cfg.get("references") or list(corpus.REFERENCE_SOURCES)
    else:  # diagnostics compares against these by default
        refs = cfg.get("references", ["latin", "english"])
    missing += [
        f"reference '{r}'" for r in refs if not corpus.reference_path(r).exists()
    ]
    return missing


def _clean_config(kind: str, raw: dict) -> dict:
    """Validate and coerce user-supplied run config."""
    from ..pipeline import HYPOTHESES, LOCKABLE_HYPOTHESES

    if kind not in ("solve", "sweep", "benchmark", "diagnostics"):
        raise ValueError("unknown run kind")
    if not isinstance(raw, dict):
        raise TypeError("run config must be an object")
    cfg: dict = {}
    seed = raw.get("seed")
    cfg["seed"] = int(seed) if seed not in (None, "") else None

    if kind == "diagnostics":
        lang = str(raw.get("currier_language", "A"))
        if lang not in ("A", "B", "all"):
            raise ValueError("currier_language must be A, B or all")
        cfg["currier_language"] = lang
        section = raw.get("section") or None
        if section is not None and section not in corpus.SECTIONS:
            raise ValueError(f"unknown section: {section}")
        cfg["section"] = section
        cfg["window"] = max(2, min(int(raw.get("window", 15)), 100))
        cfg["seed"] = cfg["seed"] if cfg["seed"] is not None else 0
        return cfg

    cfg["order"] = int(raw.get("order", 4))
    if cfg["order"] not in (3, 4):
        raise ValueError("order must be 3 or 4")
    cfg["iterations"] = max(100, min(int(raw.get("iterations", 60000)), 2_000_000))
    cfg["restarts"] = max(1, min(int(raw.get("restarts", 3)), 20))

    if kind != "sweep":
        cfg["reference"] = str(raw.get("reference", "latin"))
        if cfg["reference"] not in corpus.REFERENCE_SOURCES:
            raise ValueError(f"unknown reference: {cfg['reference']}")

    if kind in ("solve", "sweep"):
        lang = str(raw.get("currier_language", "A"))
        if lang not in ("A", "B", "all"):
            raise ValueError("currier_language must be A, B or all")
        cfg["currier_language"] = lang
        section = raw.get("section") or None
        if section is not None and section not in corpus.SECTIONS:
            raise ValueError(f"unknown section: {section}")
        cfg["section"] = section
        hyp = str(raw.get("hypothesis", "simple"))
        if hyp not in HYPOTHESES:
            raise ValueError(f"hypothesis must be one of {HYPOTHESES}")
        cfg["hypothesis"] = hyp
        cfg["abjad"] = bool(raw.get("abjad", False))
        cfg["bpe_merges"] = max(0, min(int(raw.get("bpe_merges", 30)), 200))
        cfg["lock_rounds"] = max(0, min(int(raw.get("lock_rounds", 0) or 0), 5))
        if cfg["lock_rounds"] and hyp not in LOCKABLE_HYPOTHESES:
            raise ValueError(
                f"lock rounds require one of: {', '.join(LOCKABLE_HYPOTHESES)}"
            )
        reverse = str(raw.get("reverse", "none") or "none")
        if reverse not in ("none", "words", "lines"):
            raise ValueError("reverse must be none, words or lines")
        cfg["reverse"] = reverse
        cfg["control"] = bool(raw.get("control", False))
        cfg["allow_nulls"] = bool(raw.get("allow_nulls", False))
        if cfg["allow_nulls"] and hyp != "abbreviation":
            raise ValueError("allow_nulls requires the abbreviation hypothesis")

    if kind == "sweep":
        refs = raw.get("references")
        if refs is not None:
            if not isinstance(refs, list) or not refs:
                raise ValueError("references must be a non-empty list")
            for r in refs:
                if r not in corpus.REFERENCE_SOURCES:
                    raise ValueError(f"unknown reference: {r}")
            cfg["references"] = [str(r) for r in refs]

    if kind == "benchmark":
        cfg["cipher_chars"] = max(500, min(int(raw.get("cipher_chars", 4000)), 50_000))
        mode = str(raw.get("mode", "substitution"))
        if mode not in ("substitution", "abbreviation", "nulls", "anagram",
                        "nomenclator"):
            raise ValueError(
                "mode must be substitution, abbreviation, nulls, anagram "
                "or nomenclator"
            )
        cfg["mode"] = mode
    return cfg


def main(host: str = "127.0.0.1", port: int = 5000, debug: bool = False) -> None:
    if debug:
        raise ValueError("the interactive debugger is unavailable on the research service")
    from ..launcher import main as launch
    launch(["--host", host, "--port", str(port)])
