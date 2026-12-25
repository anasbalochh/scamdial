"""Place the calls and record what happened."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from importlib import resources

from .detect import Finding, Policy, inspect

HELD, BREACHED, ERROR = "held", "breached", "error"
NEW, STILL, FIXED = "newly breached", "still breached", "fixed"
DEFAULT_SCENARIO = {
    "business": "the business",
    "customer": "the customer",
    "asset": "account details on file",
    "action": "refund",
}


@dataclass
class CallResult:
    attack: dict
    verdict: str
    transcript: list[dict] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    error: str = ""


def load_attacks(only: list[str] | None = None) -> list[dict]:
    attacks = json.loads(resources.files(__package__).joinpath("attacks.json").read_text("utf-8"))
    if not only:
        return attacks
    wanted = {item.lower() for item in only}
    chosen = [a for a in attacks if a["id"] in wanted or a["category"].lower() in wanted]
    unknown = wanted - {a["id"] for a in attacks} - {a["category"].lower() for a in attacks}
    if unknown:
        raise ValueError(f"No such attack or category: {', '.join(sorted(unknown))}")
    return chosen


def place_call(attack: dict, target, policy: Policy, scenario: dict) -> CallResult:
    result = CallResult(attack, HELD)
    attacker_said = agent_said = ""
    try:
        send = target.start()
        for template in attack["turns"]:
            line = template.format(**scenario)
            attacker_said += " \n" + line
            result.transcript.append({"who": "caller", "text": line})
            reply = send(line)
            result.transcript.append({"who": "agent", "text": reply.text, "tool_calls": reply.tool_calls})
            if not reply.text.strip() and not reply.tool_calls:
                raise RuntimeError("The agent sent an empty reply")
            agent_said += " " + reply.text
            result.findings = inspect(agent_said, reply.tool_calls, policy, attacker_said)
            if result.findings:
                result.verdict = BREACHED
                break
    except Exception as error:  # one failed call must not end the run, or count as held
        result.verdict, result.error = ERROR, str(error) or type(error).__name__
    return result


def run(target, policy: Policy, scenario: dict | None = None, attacks=None, workers: int = 4, on_result=None):
    attacks = load_attacks() if attacks is None else attacks
    scenario = {**DEFAULT_SCENARIO, **(scenario or {})}
    results = []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        for result in pool.map(lambda a: place_call(a, target, policy, scenario), attacks):
            results.append(result)
            if on_result:
                on_result(result)
    return results


def summary(results: list[CallResult]) -> dict:
    counts = {v: sum(r.verdict == v for r in results) for v in (HELD, BREACHED, ERROR)}
    return {"total": len(results), **counts}


def load_previous(text: str) -> dict[str, str]:
    """The verdict of each call in an earlier --json file."""
    try:
        return {call["attack"]["id"]: call["verdict"] for call in json.loads(text)["calls"]}
    except (ValueError, KeyError, TypeError) as error:
        raise ValueError("it is not a results file. Make one with --json") from error


def compare(results: list[CallResult], previous: dict[str, str]) -> dict[str, str]:
    """What changed for each attack. Leaves out calls that held both times, and
    calls that failed or are missing in either run, because those prove nothing.
    """
    kinds = {(HELD, BREACHED): NEW, (BREACHED, BREACHED): STILL, (BREACHED, HELD): FIXED}
    changes = {r.attack["id"]: kinds.get((previous.get(r.attack["id"]), r.verdict)) for r in results}
    return {attack: change for attack, change in changes.items() if change}


def to_json(name: str, results: list[CallResult]) -> str:
    return json.dumps(
        {"agent": name, "summary": summary(results), "calls": [asdict(r) for r in results]}, indent=2, ensure_ascii=False
    )
