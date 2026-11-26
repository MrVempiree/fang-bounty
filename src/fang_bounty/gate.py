"""7-question pre-submission gate checklist."""

from __future__ import annotations

QUESTIONS = [
    "Is the target explicitly in scope for this program?",
    "Is the vulnerability class accepted by the program?",
    "Can I reproduce it reliably in my lab or on my own test account?",
    "Is the impact real and demonstrable without harming other users?",
    "Have I checked for duplicates in public disclosures and program history?",
    "Is the evidence minimal, redacted and free of other users' data?",
    "Would I be comfortable explaining every step to the program team?",
]


def checklist() -> list[str]:
    return list(QUESTIONS)


def evaluate(answers: list[bool]) -> bool:
    """Return True only when all seven answers are yes."""
    if len(answers) != len(QUESTIONS):
        raise ValueError(f"expected {len(QUESTIONS)} answers, got {len(answers)}")
    return all(answers)


def parse_answers(text: str) -> list[bool]:
    """Parse a comma/space separated y/n answer string."""
    tokens = [t.strip().lower() for t in text.replace(",", " ").split() if t.strip()]
    answers: list[bool] = []
    for token in tokens:
        if token in ("y", "yes", "true", "1"):
            answers.append(True)
        elif token in ("n", "no", "false", "0"):
            answers.append(False)
        else:
            raise ValueError(f"invalid answer: {token!r} (use y/n)")
    return answers
