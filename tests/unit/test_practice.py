"""Check the logs of the exercises in practice/, never the state of a student's rule."""

from pathlib import Path

import pytest

from sigil.tester.log_loader import load_sample_logs

PRACTICE = Path(__file__).resolve().parent.parent.parent / "practice"
EXERCISES = {
    "1-too-noisy": "3b6ab547-1503-4a73-a9af-32c7aa2b473a",
    "2-easy-to-avoid": "5b227f38-15db-4baf-b9c3-65814e948a57",
    "3-too-narrow": "9fe5a108-2d78-441e-83b3-5d3c8a7e15d4",
    "4-another-form": "e4bc1c5a-93d7-4f62-b5f8-7a29c3d1e6b0",
    "5-from-zero": "a2105bbb-4e13-408f-b4f6-8f9c5ac2a360",
}


def test_every_exercise_is_listed() -> None:
    assert {path.name for path in PRACTICE.iterdir() if path.is_dir()} == set(EXERCISES)


@pytest.mark.parametrize("folder", ["logs", "hidden"])
@pytest.mark.parametrize("exercise", EXERCISES)
def test_exercise_logs(exercise: str, folder: str) -> None:
    logs, problems = load_sample_logs(PRACTICE / exercise / folder)

    assert problems == []
    # At least one attack and one harmless event, and no other rule is named
    assert {tuple(log.should_match_rules) for log in logs} == {(EXERCISES[exercise],), ()}
    # With another log source, the rule would skip a file without a word
    assert len({tuple(sorted(log.log_source.items())) for log in logs}) == 1
