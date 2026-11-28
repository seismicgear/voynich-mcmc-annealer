"""Regression controls for annealing after crib locks narrow the key space."""

import math
from types import SimpleNamespace

import numpy as np
import pytest

from voynich import pipeline
from voynich.annealer import anneal, anneal_anagram
from voynich.cipher import NgramView, encode_corpus
from voynich.lm import SPACE_ID, CharNgramModel
from voynich.words import AnagramScorer, WordDictionary, WordTypes


@pytest.mark.parametrize("hypothesis", ["simple", "anagram"])
@pytest.mark.parametrize("n_unlocked", [0, 1, 2])
def test_annealers_preserve_cribs_with_few_unlocked_tokens(hypothesis, n_unlocked):
    reference = "aba aca aba aca " * 40
    tokens = [[["x", "y", "x"], ["x", "z", "x"]]] * 4
    corpus = encode_corpus(tokens, ["x", "y", "z"])
    pinned = np.array([0, 1, 2], dtype=np.int64)
    locked = pinned.copy()
    if n_unlocked:
        locked[-n_unlocked:] = -1
    initial = np.array([0, 1, 25], dtype=np.int64)
    kwargs = dict(
        iterations=200, restarts=2, p_swap=1.0, seed=7,
        locked_letters=locked,
    )

    if hypothesis == "simple":
        lm = CharNgramModel(order=2).fit(reference)
        view = NgramView(corpus, 2)
        # Space is already pinned independently of crib evidence.
        kwargs["locked_letters"] = np.append(locked, -1)
        result = anneal(view, lm.logp, 1, corpus.n_tokens, **kwargs)
        key = result.best_key[0, :3]
        score_key = lambda candidate: view.score(
            np.array([list(candidate) + [SPACE_ID]]), lm.logp
        )
        assert result.best_key[0, corpus.space_token] == SPACE_ID
    else:
        word_types = WordTypes([[[0, 1, 0], [0, 2, 0]]] * 4)
        scorer = AnagramScorer(word_types, WordDictionary(reference))
        result = anneal_anagram(scorer, 3, init_key=initial, **kwargs)
        key = result.best_key
        score_key = scorer.score_key
        assert scorer.objective() == pytest.approx(result.best_score)

    np.testing.assert_array_equal(key[locked >= 0], locked[locked >= 0])
    np.testing.assert_array_equal(initial, [0, 1, 25])
    assert result.best_score == pytest.approx(score_key(key))
    assert not result.stopped_early
    if n_unlocked == 0:
        np.testing.assert_array_equal(key, pinned)
        assert result.iterations_done == 0
        assert result.restarts_done == 0
    else:
        assert result.iterations_done == 400
        assert result.restarts_done == 2
    if n_unlocked == 1:
        # The one remaining letter must still be optimized even when the
        # requested move mix consists entirely of swaps.
        exhaustive = [
            score_key(np.array([0, 1, letter], dtype=np.int64))
            for letter in range(26)
        ]
        assert result.best_score == pytest.approx(max(exhaustive))


@pytest.mark.parametrize("hypothesis", ["simple", "anagram"])
@pytest.mark.parametrize("n_unlocked", [0, 1])
def test_solve_keeps_report_after_cribs_lock_every_long_word(
    monkeypatch, hypothesis, n_unlocked
):
    # Every substituted triple is in the dictionary, so all three tokens
    # earn exactly 20 occurrences of real training-set match support.
    # A one-letter fourth token, when present, stays below the length gate.
    words = ["aaa", "bbb", "ccc"] + (["d"] if n_unlocked else [])
    lines = [
        SimpleNamespace(words=words, folio="f1r", line_number=i + 1)
        for i in range(40)
    ]
    reference = (" ".join(chr(97 + i) * 3 for i in range(26)) + " ") * 40
    monkeypatch.setattr(pipeline.corpus_mod, "load_lines", lambda **kwargs: lines)
    monkeypatch.setattr(pipeline.corpus_mod, "load_reference", lambda name: reference)

    report = pipeline.solve_voynich({
        "hypothesis": hypothesis,
        "reference": "latin",
        "order": 2,
        "bpe_merges": 0,
        "iterations": 8,
        "restarts": 1,
        "seed": 3,
        "lock_rounds": 1,
    })

    assert report["meta"]["vocab_size"] == 3 + n_unlocked
    assert len(report["locking"]) == 2
    assert all(row["locked_tokens"] == 3 for row in report["locking"])
    assert math.isfinite(report["scores"]["train_best"])
    assert math.isfinite(report["scores"]["test_heldout"])
    assert report["scores"]["word_match_rate"] == pytest.approx(1.0)
    assert report["decoded_sample"]
    assert not report["stopped_early"]
