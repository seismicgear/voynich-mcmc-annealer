"""Bounded background research runs with encrypted, exact retained evidence."""
from __future__ import annotations

import contextlib
import json
import pathlib
import secrets
import threading
import time
import traceback
from datetime import datetime, timezone

from .. import corpus, evidence
from .. import evidence_io as storage
from ..diagnostics import run_diagnostics
from ..pipeline import solve_voynich, sweep_references
from ..synthetic import run_benchmark
from ..paths import default_results_dir

MAX_HISTORY_POINTS = 600
MAX_EXPERIMENT_BYTES = evidence.MAX_EXPERIMENT_BYTES


class RunManager:
    def __init__(self, history_dir: pathlib.Path | None = None):
        self._lock = threading.RLock()
        self._operations = threading.Lock()
        self._runs: dict[int, dict] = {}
        self._history_dir = storage.absolute(history_dir or default_results_dir() / ".run-history")
        self._closed = False
        self._storage_warnings = []
        evidence.LocalCustody(forbidden_roots=(self._history_dir,))
        with storage.Directory(self._history_dir, create=True, private=True):
            pass
        self._load_history()
        self._storage_warnings.extend(evidence.clean_archive_staging(self._history_dir))

    def _path(self, run_id):
        return self._history_dir / f"run-{run_id}.evidence"

    def _allocate_id(self):
        with storage.Directory(self._history_dir, private=True) as directory:
            with storage.FileLock(directory, "history.lock", blocking=True):
                names = directory.names(maximum=evidence.MAX_RETAINED_RUNS * 4 + 1024)
                retained = sum(name.startswith(("run-", ".reserved-")) for name in names)
                if retained >= evidence.MAX_RETAINED_RUNS:
                    raise evidence.EvidenceLimit("Run history is full; retained work has not been deleted")
                for _ in range(100):
                    run_id = secrets.randbelow(2**52) + 1
                    if f"run-{run_id}.json" in names or f"run-{run_id}.evidence" in names:
                        continue
                    try:
                        directory.write_new(f".reserved-{run_id}", b"")
                    except FileExistsError:
                        continue
                    return run_id
        raise OSError("Could not reserve a unique retained run identifier")

    def _release_reservation(self, run_id):
        with storage.Directory(self._history_dir, private=True) as directory:
            try:
                directory.remove(f".reserved-{run_id}")
            except FileNotFoundError:
                pass

    def _load_history(self):
        with storage.Directory(self._history_dir, private=True) as directory:
            names = directory.names(maximum=evidence.MAX_RETAINED_RUNS * 4 + 1024)
        for name in names:
            if not name.startswith("run-") or not name.endswith((".json", ".evidence")):
                continue
            suffix = ".evidence" if name.endswith(".evidence") else ".json"
            identifier = name[4:-len(suffix)]
            if not identifier.isdecimal() or str(int(identifier)) != identifier or not 0 < int(identifier) < 2**53:
                continue
            run_id = int(identifier)
            if suffix == ".json":
                if run_id not in self._runs:
                    self._runs[run_id] = self._unavailable(run_id, "legacy",
                        "Original plaintext history is preserved. Explicit migration-only import is required.",
                        legacy=True)
                continue
            root = self._history_dir / name
            try:
                run, _ = evidence.read_state(root)
                if run.get("id") != run_id or run.get("kind") not in evidence._KINDS:
                    raise evidence.EvidenceError("Retained run identity is inconsistent")
                try:
                    recorder = evidence.Recorder(root)
                except (BlockingIOError, PermissionError):
                    run["_external"] = True
                else:
                    try:
                        run = evidence.recover_interrupted(recorder)
                    finally:
                        recorder.close()
                run["_root"] = root
                run["stop_event"] = threading.Event()
                run["thread"] = None
                run["recorder"] = None
                self._runs[run_id] = run
            except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
                self._runs[run_id] = self._unavailable(run_id, "error",
                    f"Retained encrypted history could not be opened: {type(exc).__name__}: {exc}")

    def _unavailable(self, run_id, status, error, *, legacy=False):
        return {"id": run_id, "kind": "legacy" if legacy else "retained",
                "config": {}, "status": status, "started": "", "progress": {},
                "history": [], "result": None, "error": error, "custody": evidence.UNSIGNED,
                "stop_event": threading.Event(), "recorder": None, "thread": None,
                "_external": True, "_root": self._path(run_id), "legacy_pending": legacy}

    @contextlib.contextmanager
    def _operation(self):
        if not self._operations.acquire(blocking=False):
            raise evidence.EvidenceLimit("A research transfer or custody operation is already active")
        try:
            yield
        finally:
            self._operations.release()

    def _lookup(self, run_id):
        if type(run_id) is not int:
            raise evidence.EvidenceError("Run identifier must be an integer")
        with self._lock:
            run = self._runs.get(run_id)
        if run is None:
            raise KeyError(run_id)
        return run

    @contextlib.contextmanager
    def _recorder(self, run, *, persist_live=False):
        recorder = None
        owned = False
        held = False
        try:
            with self._lock:
                recorder = run.get("recorder")
                owned = recorder is None
                if not owned:
                    recorder.lock.acquire()
                    held = True
                    if persist_live:
                        recorder.persist(run)
            if owned:
                if run.get("legacy_pending"):
                    raise evidence.EvidenceError("Use explicit migration-only import for plaintext legacy history")
                recorder = evidence.Recorder(run["_root"])
                recorder.lock.acquire()
                held = True
            yield recorder
        finally:
            if held:
                recorder.lock.release()
            if owned and recorder is not None:
                recorder.close()

    def list_runs(self):
        with self._lock:
            return [self._summary(run) for run in self._runs.values()]

    def get(self, run_id):
        with self._lock:
            run = self._runs.get(run_id)
            if run is None:
                return None
            result = run.get("result")
            reference = run.get("result_ref")
            root = run.get("_root")
            out = self._summary(run)
            out["history"] = list(run["history"])
        if result is None and reference is not None:
            try:
                result = evidence.restore_value(evidence.parse_canonical(evidence._read_object(root, reference)))
            except (OSError, ValueError, KeyError, TypeError) as exc:
                out["history_error"] = f"{type(exc).__name__}: {exc}"
        if result is not None:
            result = {key: value for key, value in result.items() if key != "history"}
        out["result"] = result
        return out

    def stop(self, run_id):
        with self._lock:
            run = self._runs.get(run_id)
            if not run or run["status"] != "running" or run.get("_external"):
                return False
            run["stop_event"].set()
            run["stop_requested"] = datetime.now(timezone.utc).isoformat()
            recorder = run["recorder"]
            recorder.event("stop-requested", {"requested": run["stop_requested"]})
            recorder.persist(run)
        return True

    def start_solve(self, config):
        return self._start("solve", config)

    def start_benchmark(self, config):
        return self._start("benchmark", config)

    def start_sweep(self, config):
        return self._start("sweep", config)

    def start_diagnostics(self, config):
        return self._start("diagnostics", config)

    def _new_run(self, kind, config, *, execute=True):
        if kind not in evidence._KINDS or not isinstance(config, dict):
            raise evidence.EvidenceError("Unknown research kind or configuration")
        copied = evidence.restore_value(evidence.exact_value(config))
        with self._lock:
            if self._closed:
                raise evidence.EvidenceError("This run manager is closing")
            slot = None
            if execute:
                with storage.Directory(self._history_dir, private=True) as directory:
                    for index in range(evidence.MAX_ACTIVE_RUNS):
                        try:
                            slot = storage.FileLock(directory, f"worker-{index}.lock", blocking=False)
                            break
                        except (BlockingIOError, PermissionError):
                            continue
                if slot is None:
                    raise evidence.EvidenceLimit("The two-run concurrency bound has been reached")
            try:
                run_id = self._allocate_id()
                root = self._path(run_id)
                recorder = evidence.Recorder(root, create=True)
            except BaseException:
                if slot is not None:
                    slot.close()
                raise
            run = {"id": run_id, "kind": kind, "config": copied, "status": "running",
                   "started": datetime.now(timezone.utc).isoformat(), "progress": {},
                   "history": [], "result": None, "error": None, "custody": evidence.UNSIGNED,
                   "provenance_scope": "captured", "stop_event": threading.Event(),
                   "recorder": recorder, "thread": None, "_root": root, "_worker_slot": slot}
            try:
                recorder.persist(run)
                recorder.event("run-created", {"id": run_id, "kind": kind,
                    "configuration": copied, "started": run["started"]})
                recorder.persist(run)
            except BaseException:
                recorder.close()
                if slot is not None:
                    slot.close()
                raise
            self._runs[run_id] = run
            self._release_reservation(run_id)
            return run

    def _start(self, kind, config):
        run = self._new_run(kind, config)
        thread = threading.Thread(target=self._work, args=(run,), daemon=True,
                                  name=f"voynich-run-{run['id']}")
        with self._lock:
            run["thread"] = thread
        try:
            thread.start()
        except BaseException as exc:
            with self._lock:
                run["status"] = "error"
                run["error"] = f"Worker start failed: {type(exc).__name__}: {exc}"
                run["closed"] = datetime.now(timezone.utc).isoformat()
                run["recorder"].persist(run)
                run["recorder"].close()
                run["recorder"] = None
                if run.get("_worker_slot") is not None:
                    run["_worker_slot"].close()
                    run["_worker_slot"] = None
            raise
        return run["id"]

    def run_sync(self, kind, config, *, progress=None):
        run = self._new_run(kind, config)
        self._work(run, external_progress=progress)
        if run["status"] == "error":
            raise evidence.EvidenceError(f"Run {run['id']} retained its failure: {run['error']}")
        if run["result"] is None:
            raise evidence.EvidenceError(f"Run {run['id']} retained partial work without a completed report")
        return run["result"], run["_root"]

    def _work(self, run, external_progress=None):
        recorder = run["recorder"]
        def on_progress(point):
            recorder.event("progress", point)
            with self._lock:
                run["progress"] = dict(point)
                history = run["history"]
                step = point["restart"] * point["total_iterations"] + point["iteration"]
                if "lang_index" in point:
                    step += point["lang_index"] * point["total_iterations"] * point["restarts"]
                history.append([step, point["best_score"]])
                if len(history) > MAX_HISTORY_POINTS:
                    run["history"] = history[::2]
                recorder.persist(run)
            if external_progress is not None:
                external_progress(point)
        interrupted = None
        try:
            with recorder, corpus.corpus_snapshot(on_capture=recorder.capture_corpus) as inputs:
                recorder.capture_build()
                recorder.persist(run)
                if run["kind"] == "solve":
                    report = solve_voynich(run["config"], progress=on_progress,
                                            should_stop=run["stop_event"].is_set)
                elif run["kind"] == "diagnostics":
                    report = run_diagnostics(run["config"])
                elif run["kind"] == "sweep":
                    config = dict(run["config"])
                    references = config.pop("references", None)
                    report = sweep_references(config, references=references, progress=on_progress,
                                              should_stop=run["stop_event"].is_set)
                else:
                    config = run["config"]
                    text = corpus.load_reference(config.get("reference", "english"))
                    report = run_benchmark(text,
                        order=int(config.get("order", 4)), cipher_chars=int(config.get("cipher_chars", 4000)),
                        iterations=int(config.get("iterations", 20000)), restarts=int(config.get("restarts", 2)),
                        seed=config.get("seed"), mode=config.get("mode", "substitution"),
                        progress=on_progress, should_stop=run["stop_event"].is_set)
                recorder.event("corpus-snapshot-closed", inputs.identity())
                if run["kind"] != "benchmark":
                    report["saved_to"] = str(run["_root"])
                recorder.event("run-outcome", report)
                with self._lock:
                    run["result"] = report
                    run["status"] = "stopped" if run["stop_event"].is_set() or self._closed else "done"
                    run["closed"] = datetime.now(timezone.utc).isoformat()
                    recorder.event("run-closed", {"status": run["status"], "closed": run["closed"]})
                    recorder.persist(run)
        except BaseException as exc:
            interrupted = exc if isinstance(exc, (KeyboardInterrupt, SystemExit)) else None
            with self._lock:
                run["status"] = "cancelled" if interrupted is not None else "error"
                run["error"] = f"{type(exc).__name__}: {exc}"
                run["traceback"] = traceback.format_exc()
                run["closed"] = datetime.now(timezone.utc).isoformat()
                try:
                    recorder.event("run-failed", {"status": run["status"], "error": run["error"],
                        "traceback": run["traceback"], "closed": run["closed"]})
                except (OSError, ValueError, TypeError) as persistence:
                    run["persistence_error"] = f"{type(persistence).__name__}: {persistence}"
                try:
                    recorder.persist(run)
                except (OSError, ValueError, TypeError) as persistence:
                    run["persistence_error"] = f"{type(persistence).__name__}: {persistence}"
        finally:
            with self._lock:
                recorder.close()
                run["recorder"] = None
                if run.get("_worker_slot") is not None:
                    run["_worker_slot"].close()
                    run["_worker_slot"] = None
        if interrupted is not None:
            raise interrupted

    def export_run(self, run_id: int) -> bytes:
        run = self._lookup(run_id)
        with self._operation(), self._recorder(run, persist_live=True) as recorder:
            return evidence.export_experiment(recorder)

    def _restore(self, imported):
        run = self._new_run(imported.run["kind"], imported.run["config"], execute=False)
        recorder = run["recorder"]
        try:
            restored = evidence.restore_into(recorder, imported, run["id"])
            restored.update({"_root": run["_root"], "stop_event": run["stop_event"],
                             "thread": None, "recorder": None})
            with self._lock:
                self._runs[run["id"]] = restored
            return {"id": restored["id"], "origin_id": imported.run["id"],
                    "origin_status": imported.run["status"], "status": restored["status"],
                    "kind": restored["kind"], "custody": evidence.UNSIGNED,
                    "origin_custody": restored["origin"]["custody"]}
        except BaseException as exc:
            with self._lock:
                run["status"] = "rejected"
                run["closed"] = datetime.now(timezone.utc).isoformat()
                run["error"] = f"Restore rejected: {type(exc).__name__}: {exc}"
                recorder.persist(run)
                run["recorder"] = None
            raise
        finally:
            recorder.close()

    def restore_run(self, data: bytes) -> dict:
        with self._operation():
            imported = evidence.import_zip(data)
            try:
                return self._restore(imported)
            finally:
                imported.close()

    def finalize_run(self, run_id: int) -> dict:
        run = self._lookup(run_id)
        with self._operation(), self._recorder(run) as recorder:
            result = evidence.finalize(recorder)
            result["archive_source"] = str(evidence.archive_source_path(recorder))
        with self._lock:
            run["publication_retained"] = True
        return result

    def archive_run(self, run_id: int, plan: dict) -> dict:
        run = self._lookup(run_id)
        with self._operation(), self._recorder(run) as recorder:
            result = evidence.archive_experiment(recorder, plan)
            return {"id": run_id, **result}

    def restore_archive(self, plan: dict) -> dict:
        from ..custody import archive_directory
        with self._operation():
            result = archive_directory("restore", self._history_dir, plan)
            if result.get("state") != "RESTORED" or not result.get("restored_directory"):
                return result
            imported = evidence.import_directory(pathlib.Path(result["restored_directory"]))
            try:
                restored = self._restore(imported)
                return {**result, **restored}
            finally:
                imported.close()

    def migrate_legacy_run(self, run_id: int, *, migration_only=False):
        if not migration_only:
            raise evidence.EvidenceError("Legacy history decoding requires the explicit migration-only flag")
        with self._operation():
            with storage.Directory(self._history_dir, private=True) as directory:
                raw = directory.read(f"run-{run_id}.json", maximum=20_000_000)
            document = json.loads(raw.decode("utf-8"), object_pairs_hook=evidence._unique_pairs)
            old = document.get("run") if isinstance(document, dict) else None
            if (not isinstance(document, dict) or document.get("schema_version") != 1 or not isinstance(old, dict)
                    or old.get("id") != run_id or old.get("kind") not in evidence._KINDS
                    or old.get("status") not in {"done", "stopped", "error"}
                    or not isinstance(old.get("config"), dict) or not isinstance(old.get("history"), list)
                    or not isinstance(old.get("progress"), dict) or not isinstance(old.get("started"), str)
                    or not isinstance(old.get("result"), (dict, type(None)))):
                raise evidence.EvidenceError("Unsupported original legacy history")
            run = self._new_run(old["kind"], old["config"], execute=False)
            recorder = run["recorder"]
            try:
                original = recorder.blob(raw)
                recorder.event("legacy-migration", {"original_bytes": original,
                    "original_run": old, "scope": "original legacy state only; execution source was not captured"})
                run.update({key: old[key] for key in ("status", "started", "progress", "history", "result", "error")})
                run["origin"] = {"run_id": run_id, "status": old["status"],
                                 "legacy_original": original, "custody": evidence.UNSIGNED}
                run["provenance_scope"] = "legacy_local_snapshot"
                run["closed"] = datetime.now(timezone.utc).isoformat()
                recorder.persist(run)
                return {"id": run["id"], "origin_id": run_id, "status": run["status"],
                        "kind": run["kind"], "custody": evidence.UNSIGNED}
            finally:
                recorder.close()
                run["recorder"] = None

    def shutdown(self):
        with self._lock:
            self._closed = True
            active = [run for run in self._runs.values()
                      if run["status"] == "running" and run.get("recorder") is not None]
            for run in active:
                run["stop_event"].set()
                run["stop_requested"] = datetime.now(timezone.utc).isoformat()
                try:
                    run["recorder"].persist(run)
                except (OSError, ValueError, TypeError) as exc:
                    run["persistence_error"] = f"{type(exc).__name__}: {exc}"
        deadline = time.monotonic() + 2.0
        for run in active:
            thread = run.get("thread")
            if thread is not None and thread is not threading.current_thread():
                thread.join(timeout=max(0.0, deadline - time.monotonic()))
        with self._lock:
            for run in active:
                if run["status"] == "running" and run.get("recorder") is not None:
                    run["status"] = "interrupted"
                    run["closed"] = datetime.now(timezone.utc).isoformat()
                    run["shutdown_incomplete"] = True
                    try:
                        run["recorder"].persist(run)
                    except (OSError, ValueError, TypeError) as exc:
                        run["persistence_error"] = f"{type(exc).__name__}: {exc}"

    @staticmethod
    def _summary(run):
        return {"id": run["id"], "kind": run["kind"], "status": run["status"],
                "started": run["started"], "config": run["config"],
                "progress": run["progress"], "error": run["error"],
                "custody": evidence.UNSIGNED, "origin": run.get("origin"),
                "publication_retained": bool(run.get("publication_retained")),
                "provenance_scope": run.get("provenance_scope", "unavailable"),
                "persistence_error": run.get("persistence_error"),
                "legacy_pending": bool(run.get("legacy_pending"))}
