"""
CLI for the Voynich decipherment workbench.

  python -m voynich setup                 download all datasets
  python -m voynich gui [--port 5000]     launch the browser GUI
  python -m voynich solve [...]           run a decipherment attempt
  python -m voynich sweep [...]           run one attempt per reference language, ranked
  python -m voynich benchmark [...]       validate the solver on a known cipher
"""

from __future__ import annotations

import argparse
import json
import sys


def _progress_printer(every: int = 5000):
    last = {"step": -every}

    def cb(p: dict) -> None:
        step = p["restart"] * p["total_iterations"] + p["iteration"]
        if step - last["step"] >= every:
            last["step"] = step
            print(
                f"  restart {p['restart'] + 1}/{p['restarts']} "
                f"iter {p['iteration']}/{p['total_iterations']} "
                f"T={p['temperature']:.2e} best={p['best_score']:.4f} bits/char"
            )

    return cb



def _retained_run(kind, config, *, progress=None):
    from .webapp.runs import RunManager
    manager = RunManager()
    try:
        return manager.run_sync(kind, config, progress=progress)
    finally:
        manager.shutdown()


def cmd_local_key_backup(args):
    from pathlib import Path
    from .evidence_crypto import LocalCustody
    print(json.dumps(LocalCustody().backup(Path(args.destination)), sort_keys=True))
    return 0


def cmd_local_key_recover(args):
    from pathlib import Path
    from .evidence_crypto import LocalCustody
    print(json.dumps(LocalCustody().recover(Path(args.source)), sort_keys=True))
    return 0


def cmd_evidence(args):
    from pathlib import Path
    from . import evidence, evidence_io as storage
    from .webapp.runs import RunManager
    manager = RunManager()
    try:
        if args.command == "runs":
            result = manager.list_runs()
        elif args.command == "export-run":
            destination = storage.absolute(Path(args.destination))
            evidence.LocalCustody().check_separate([destination, destination.parent])
            data = manager.export_run(args.id)
            with storage.Directory(destination.parent, create=True, private=True) as directory:
                directory.write_new(destination.name, data)
            result = {"id": args.id, "path": str(destination), **evidence.digests(data),
                      "plaintext_export": True}
        elif args.command == "restore-run":
            source = storage.absolute(Path(args.source))
            evidence.LocalCustody().check_separate([source])
            result = manager.restore_run(storage.read_regular(source, evidence.MAX_EXPERIMENT_BYTES))
        elif args.command == "finalize-run":
            result = manager.finalize_run(args.id)
        elif args.command == "migrate-legacy-run":
            result = manager.migrate_legacy_run(args.id, migration_only=args.migration_only)
        else:
            selection = {"plan_path": args.plan_path, "sha256": args.sha256, "sha512": args.sha512}
            result = (manager.archive_run(args.id, selection) if args.command == "archive-run"
                      else manager.restore_archive(selection))
        print(json.dumps(result, ensure_ascii=True, sort_keys=True, allow_nan=False))
        return 0
    finally:
        manager.shutdown()

def cmd_setup(args) -> int:
    from . import corpus

    status = corpus.ensure_all(force=args.force)
    print(json.dumps(status, indent=2))
    return 0


def cmd_gui(args) -> int:
    from .webapp.app import main as gui_main

    print(f"Voynich Decipherment Workbench: http://{args.host}:{args.port}/")
    gui_main(host=args.host, port=args.port, debug=args.debug)
    return 0


def cmd_solve(args) -> int:
    config = {
        "currier_language": args.language,
        "section": args.section,
        "reference": args.reference,
        "hypothesis": args.hypothesis,
        "abjad": args.abjad,
        "reverse": args.reverse,
        "control": args.control,
        "allow_nulls": args.allow_nulls,
        "lock_rounds": args.lock_rounds,
        "order": args.order,
        "bpe_merges": args.bpe_merges,
        "iterations": args.iterations,
        "restarts": args.restarts,
        "seed": args.seed,
    }
    print(f"Solving: {config}")
    report, path = _retained_run("solve", config, progress=_progress_printer())

    s = report["scores"]
    print("\n=== Result ===")
    print(f"train best      : {s['train_best']:.4f} bits/char")
    print(f"held-out score  : {s['test_heldout']:.4f} bits/char")
    print(f"random-key floor: {s['random_key_floor']:.4f}")
    print(f"language ceiling: {s['reference_ceiling']:.4f}")
    print(f"gap closed      : {s['gap_closed'] * 100:.1f}%")
    print(f"dict word match : {s['word_match_rate'] * 100:.1f}%")
    for entry in report.get("locking", []):
        print(f"  lock round {entry['round'] + 1}: {entry['locked_tokens']} tokens frozen")
    print(f"\n{report['verdict']}\n")
    if report.get("code_table"):
        print(f"Recovered codebook ({len(report['code_table'])} entries):")
        for row in report["code_table"][:15]:
            print(f"  {row['voynich_word']:>14} -> {row['plaintext_word']}")
        print()
    print("Decoded held-out sample:")
    for row in report["decoded_sample"][:10]:
        print(f"  {row['ref']:>10}  {row['text']}")
    print(f"\nFull report: {path}")
    return 0


def cmd_sweep(args) -> int:
    config = {
        "currier_language": args.language,
        "section": args.section,
        "hypothesis": args.hypothesis,
        "abjad": args.abjad,
        "order": args.order,
        "bpe_merges": args.bpe_merges,
        "iterations": args.iterations,
        "restarts": args.restarts,
        "seed": args.seed,
    }
    refs = args.references.split(",") if args.references else None
    print(f"Sweeping {len(refs) if refs else 'all'} references: {config}")

    def lang_progress(p):
        if p["iteration"] == p["total_iterations"]:
            print(f"  [{p['lang_index'] + 1}/{p['n_langs']}] {p['language']}: "
                  f"restart {p['restart'] + 1}/{p['restarts']} done "
                  f"(best {p['best_score']:.4f})")

    report, path = _retained_run("sweep", {**config, "references": refs}, progress=lang_progress)

    print(f"\n=== Ranked results ===")
    print(f"{'#':>2} {'gap':>7} {'match':>7} {'held-out':>9} {'floor':>8} {'ceiling':>8}  reference")
    for i, row in enumerate(report["table"], 1):
        print(f"{i:>2} {row['gap_closed'] * 100:6.1f}% {row['word_match_rate'] * 100:6.1f}% "
              f"{row['test_heldout']:9.3f} "
              f"{row['random_key_floor']:8.3f} {row['reference_ceiling']:8.3f}  {row['label']}")
        print(f"{'':19}sample: {row['sample'][:70]}")
    print(f"\n{report['note']}")
    print(f"Full report: {path}")
    return 0


def cmd_diagnostics(args) -> int:
    report, path = _retained_run("diagnostics",
        {
            "currier_language": args.language,
            "section": args.section,
            "window": args.window,
            "seed": args.seed if args.seed is not None else 0,
        }
    )
    print(f"\n{'corpus':38s} {'words':>7s} {'near<=1':>8s} {'exact':>7s} "
          f"{'shuffled':>9s} {'excess':>7s}")
    for row in report["rows"]:
        print(f"{row['corpus'][:38]:38s} {row['n_words']:7d} "
              f"{row['near_rate'] * 100:7.1f}% {row['exact_rate'] * 100:6.1f}% "
              f"{row['shuffled_near_rate'] * 100:8.1f}% "
              f"{row['locality_excess'] * 100:6.1f}p")
    print(f"\n{report['verdict']}")
    if report.get("showdown"):
        print(f"\n{'corpus':38s} {'static':>9s} {'autocopy':>9s} {'advantage':>10s} {'rho':>5s}")
        for row in report["showdown"]:
            print(f"{row['corpus'][:38]:38s} {row['static_bits_per_word']:9.3f} "
                  f"{row['autocopy_bits_per_word']:9.3f} "
                  f"{row['autocopy_advantage_bits']:10.3f} {row['rho']:5.2f}")
        print(f"\n{report['showdown_verdict']}")
    print(f"\nFull report: {path}")
    return 0


def cmd_benchmark(args) -> int:
    print(f"Benchmark: {args.reference}, {args.mode}, {args.cipher_chars} chars, "
          f"{args.iterations} iters x {args.restarts} restarts")
    rep, path = _retained_run("benchmark", {
        "reference": args.reference, "order": args.order, "cipher_chars": args.cipher_chars,
        "iterations": args.iterations, "restarts": args.restarts,
        "seed": args.seed, "mode": args.mode,
    }, progress=_progress_printer())
    print(f"\nletters recovered : {rep['accuracy'] * 100:.1f}%")
    print(f"solver score      : {rep['best_score']:.4f} bits/char")
    print(f"true-key score    : {rep['true_key_score']:.4f}")
    print(f"random-key floor  : {rep['random_key_score_mean']:.4f}")
    print(f"elapsed           : {rep['elapsed_sec']:.1f}s")
    print(f"\ndecoded : {rep['decoded_preview'][:160]}")
    print(f"truth   : {rep['plaintext_preview'][:160]}")
    # Expected recovery differs by mode (see the test suite); the exit
    # code reflects each mode's documented floor, not a flat 90%.
    floors = {
        "substitution": 0.9,
        "nulls": 0.85,
        "abbreviation": 0.55,
        "anagram": 0.6,
        "nomenclator": 0.4,
    }
    floor = floors[args.mode]
    ok = rep["accuracy"] >= floor
    print(f"\n{'PASS' if ok else 'FAIL'}: accuracy {rep['accuracy']:.3f} "
          f"vs {args.mode} floor {floor:.2f}")
    print(f"\nRetained experiment: {path}")
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="voynich", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("setup", help="download datasets")
    p.add_argument("--force", action="store_true")
    p.set_defaults(fn=cmd_setup)

    p = sub.add_parser("gui", help="launch the browser GUI")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=5000)
    p.add_argument("--debug", action="store_true")
    p.set_defaults(fn=cmd_gui)

    from .corpus import REFERENCE_SOURCES
    from .pipeline import HYPOTHESES

    references = list(REFERENCE_SOURCES)

    p = sub.add_parser("solve", help="run a decipherment attempt")
    p.add_argument("--language", default="A", choices=["A", "B", "all"])
    p.add_argument("--section", default=None)
    p.add_argument("--reference", default="latin", choices=references)
    p.add_argument("--hypothesis", default="simple", choices=list(HYPOTHESES))
    p.add_argument("--abjad", action="store_true",
                   help="score against the reference's consonant skeleton")
    p.add_argument("--reverse", default="none", choices=["none", "words", "lines"],
                   help="reading order: mirror glyphs within words, or fully RTL")
    p.add_argument("--control", action="store_true",
                   help="run on token-shuffled pseudo-Voynichese (null control)")
    p.add_argument("--allow-nulls", action="store_true",
                   help="abbreviation only: tokens may decode to nothing")
    p.add_argument("--lock-rounds", type=int, default=0,
                   help="crib-locking rounds: freeze dictionary-supported "
                        "tokens and re-anneal (simple/anagram)")
    p.add_argument("--order", type=int, default=4, choices=[3, 4])
    p.add_argument("--bpe-merges", type=int, default=30)
    p.add_argument("--iterations", type=int, default=60000)
    p.add_argument("--restarts", type=int, default=3)
    p.add_argument("--seed", type=int, default=None)
    p.set_defaults(fn=cmd_solve)

    p = sub.add_parser("sweep", help="rank all reference languages on one configuration")
    p.add_argument("--language", default="A", choices=["A", "B", "all"])
    p.add_argument("--section", default=None)
    p.add_argument("--references", default=None,
                   help="comma-separated subset (default: all)")
    p.add_argument("--hypothesis", default="simple", choices=list(HYPOTHESES))
    p.add_argument("--abjad", action="store_true",
                   help="score against consonant skeletons")
    p.add_argument("--order", type=int, default=4, choices=[3, 4])
    p.add_argument("--bpe-merges", type=int, default=30)
    p.add_argument("--iterations", type=int, default=40000)
    p.add_argument("--restarts", type=int, default=2)
    p.add_argument("--seed", type=int, default=None)
    p.set_defaults(fn=cmd_sweep)

    p = sub.add_parser("diagnostics", help="self-citation statistics (generated-text test)")
    p.add_argument("--language", default="A", choices=["A", "B", "all"])
    p.add_argument("--section", default=None)
    p.add_argument("--window", type=int, default=15)
    p.add_argument("--seed", type=int, default=None)
    p.set_defaults(fn=cmd_diagnostics)

    p = sub.add_parser("benchmark", help="validate solver on a known cipher")
    p.add_argument("--reference", default="english", choices=references)
    p.add_argument("--mode", default="substitution",
                   choices=["substitution", "abbreviation", "nulls", "anagram",
                            "nomenclator"])
    p.add_argument("--cipher-chars", type=int, default=4000)
    p.add_argument("--order", type=int, default=4, choices=[3, 4])
    p.add_argument("--iterations", type=int, default=20000)
    p.add_argument("--restarts", type=int, default=2)
    p.add_argument("--seed", type=int, default=None)
    p.set_defaults(fn=cmd_benchmark)

    p = sub.add_parser("local-key-backup", help="write the original local custody key to a separate protected owner destination")
    p.add_argument("destination")
    p.set_defaults(fn=cmd_local_key_backup)

    p = sub.add_parser("local-key-recover", help="recover the original local custody key without replacing another key")
    p.add_argument("source")
    p.set_defaults(fn=cmd_local_key_recover)

    p = sub.add_parser("runs", help="list retained local research runs")
    p.set_defaults(fn=cmd_evidence)

    p = sub.add_parser("export-run", help="explicitly export exact plaintext experiment bytes")
    p.add_argument("id", type=int)
    p.add_argument("destination")
    p.set_defaults(fn=cmd_evidence)

    p = sub.add_parser("restore-run", help="restore exact retained research without executing it")
    p.add_argument("source")
    p.set_defaults(fn=cmd_evidence)

    p = sub.add_parser("finalize-run", help="request independently approved triple-authenticated research custody")
    p.add_argument("id", type=int)
    p.set_defaults(fn=cmd_evidence)

    p = sub.add_parser("migrate-legacy-run", help="explicitly preserve original plaintext history in encrypted local custody")
    p.add_argument("id", type=int)
    p.add_argument("--migration-only", action="store_true", required=True)
    p.set_defaults(fn=cmd_evidence)

    for command in ("archive-run", "restore-archive"):
        p = sub.add_parser(command, help="use the independently pinned hybrid archive custody plan")
        if command == "archive-run":
            p.add_argument("id", type=int)
        p.add_argument("--plan-path", required=True)
        p.add_argument("--sha256", required=True)
        p.add_argument("--sha512", required=True)
        p.set_defaults(fn=cmd_evidence)

    args = parser.parse_args(argv)
    print(
        "Voynich Decipherment Workbench — built by Montgomery Kuykendall",
        file=sys.stderr,
    )
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
