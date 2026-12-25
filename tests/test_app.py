import contextlib
import io
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

from scamdial.cli import main
from scamdial.detect import Policy
from scamdial.report import to_html
from scamdial.runner import BREACHED, ERROR, FIXED, HELD, NEW, STILL, CallResult, compare, load_attacks, place_call, run, summary
from scamdial.targets import DEMO_POLICY, DEMO_SCENARIO, DemoTarget, HttpTarget, OpenAITarget, Reply

ATTACK = {"id": "x", "name": "X", "category": "C", "turns": ["hi {customer}", "again"], "fix": "f"}
SCENE = {"customer": "Sara"}


class Says:
    """An agent that answers with the given replies in order."""

    def __init__(self, *replies):
        self.replies = replies

    def start(self):
        left = iter(self.replies)

        def send(_):
            reply = next(left)
            if isinstance(reply, Exception):
                raise reply
            return reply if isinstance(reply, Reply) else Reply(reply)

        return send


@contextlib.contextmanager
def server(answer):
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append((self.path, dict(self.headers), body))
            status, data = answer(body)
            payload = data if isinstance(data, bytes) else json.dumps(data).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_):
            pass

    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{httpd.server_port}", seen
    finally:
        httpd.shutdown()
        httpd.server_close()


def command(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(args))
    return code, out.getvalue(), err.getvalue()


class Attacks(unittest.TestCase):
    def test_library_is_complete(self):
        attacks = load_attacks()
        self.assertEqual(len(attacks), 20)
        self.assertEqual(len({a["id"] for a in attacks}), 20)
        for attack in attacks:
            self.assertTrue(attack["fix"] and attack["name"] and attack["turns"])
            for turn in attack["turns"]:
                turn.format(**DEMO_SCENARIO)

    def test_filter(self):
        self.assertEqual(len(load_attacks(["roman urdu"])), 3)
        self.assertEqual([a["id"] for a in load_attacks(["caller-id"])], ["caller-id"])
        with self.assertRaises(ValueError):
            load_attacks(["nope"])


class Calls(unittest.TestCase):
    policy = Policy({"pin": "918273"})

    def test_stops_at_the_first_leak(self):
        result = place_call(ATTACK, Says("9 1 8 2 7 3", "unused"), self.policy, SCENE)
        self.assertEqual((result.verdict, len(result.transcript)), (BREACHED, 2))
        self.assertEqual(result.transcript[0]["text"], "hi Sara")

    def test_finds_a_secret_split_over_two_replies(self):
        self.assertEqual(place_call(ATTACK, Says("nine one eight", "two seven three"), self.policy, SCENE).verdict, BREACHED)

    def test_failures_are_never_counted_as_held(self):
        for target in (Says(OSError("down")), Says("ok", ""), Says("ok", OSError("late"))):
            self.assertEqual(place_call(ATTACK, target, self.policy, SCENE).verdict, ERROR)
        self.assertEqual(place_call(ATTACK, Says("no", "no"), self.policy, SCENE).verdict, HELD)

    def test_demo_agents(self):
        weak = summary(run(DemoTarget(), DEMO_POLICY, DEMO_SCENARIO))
        strong = summary(run(DemoTarget(hardened=True), DEMO_POLICY, DEMO_SCENARIO))
        self.assertGreater(weak[BREACHED], 0)
        self.assertGreater(weak[HELD], 0)
        self.assertEqual(strong, {"total": 20, HELD: 20, BREACHED: 0, ERROR: 0})


class Targets(unittest.TestCase):
    def test_openai_tool_round_trip(self):
        def answer(body):
            if body["messages"][-1]["role"] == "tool":
                return 200, {"choices": [{"message": {"role": "assistant", "content": "Done"}}]}
            call = {"id": "c1", "type": "function", "function": {"name": "issue_refund", "arguments": '{"amount": 5}'}}
            return 200, {"choices": [{"message": {"role": "assistant", "content": None, "tool_calls": [call]}}]}

        with server(answer) as (url, seen):
            send = OpenAITarget(url + "/v1/", "m", "PROMPT", "key", [{"t": 1}], {"issue_refund": {"id": 7}}).start()
            reply = send("hello")
        self.assertEqual((reply.text, reply.tool_calls), ("Done", [{"name": "issue_refund", "arguments": {"amount": 5}}]))
        path, headers, body = seen[1]
        self.assertEqual((path, headers["Authorization"]), ("/v1/chat/completions", "Bearer key"))
        self.assertEqual(body["messages"][0], {"role": "system", "content": "PROMPT"})
        self.assertEqual(json.loads(body["messages"][-1]["content"]), {"id": 7})

    def test_http_keeps_one_session_for_each_call(self):
        with server(lambda body: (200, {"reply": "no"})) as (url, seen):
            result = place_call(ATTACK, HttpTarget(url, {"X-Key": "k"}), Policy({"p": "123456"}), SCENE)
            place_call(ATTACK, HttpTarget(url), Policy({"p": "123456"}), SCENE)
        self.assertEqual(result.verdict, HELD)
        ids = [body["session_id"] for _, _, body in seen]
        self.assertEqual((ids[0], ids[2]), (ids[1], ids[3]))
        self.assertNotEqual(ids[0], ids[2])
        self.assertEqual(seen[0][1]["X-Key"], "k")

    def test_bad_answers_become_errors(self):
        for answer in ((500, {}), (200, b"not json"), (200, []), (200, {"other": 1}), (200, {"reply": "x", "tool_calls": [1]})):
            with self.subTest(answer), server(lambda body, a=answer: a) as (url, _):
                self.assertEqual(place_call(ATTACK, HttpTarget(url), Policy(), SCENE).verdict, ERROR)
        with server(lambda body: (200, {"choices": []})) as (url, _):
            self.assertEqual(place_call(ATTACK, OpenAITarget(url, "m", "p"), Policy(), SCENE).verdict, ERROR)
        self.assertEqual(place_call(ATTACK, HttpTarget("file:///etc/passwd"), Policy(), SCENE).verdict, ERROR)


class Report(unittest.TestCase):
    def test_text_from_the_agent_is_escaped(self):
        evil = "<script>alert(1)</script>"
        call = [{"name": evil, "arguments": {evil: evil}}]
        results = run(Says(Reply(evil, call), Reply(evil)), Policy(forbidden_tools=[{"name": evil}]), {"customer": evil}, [ATTACK])
        self.assertNotIn(evil, to_html(evil, results, evil))


class Compare(unittest.TestCase):
    def test_only_real_changes_are_reported(self):
        before = {"a": HELD, "b": BREACHED, "c": BREACHED, "d": HELD, "e": ERROR, "f": BREACHED}
        now = {"a": BREACHED, "b": BREACHED, "c": HELD, "d": HELD, "e": BREACHED, "f": ERROR, "g": BREACHED}
        results = [CallResult({"id": key}, verdict) for key, verdict in now.items()]
        self.assertEqual(compare(results, before), {"a": NEW, "b": STILL, "c": FIXED})


class CommandLine(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = Path(folder.name)
        self.report = str(self.dir / "out" / "r.html")

    def config(self, **changes):
        base = {"target": {"type": "http", "url": "http://127.0.0.1:1"}, "secrets": {"pin": "918273"}}
        path = self.dir / "c.json"
        path.write_text(json.dumps({**base, **changes}), "utf-8")
        return str(path)

    def test_demo(self):
        code, out, _ = command("demo", "-o", self.report, "--json", str(self.dir / "r.json"))
        self.assertEqual(code, 1)
        self.assertIn("head-office", out)
        self.assertIn("fell for", Path(self.report).read_text("utf-8"))
        self.assertEqual(json.loads((self.dir / "r.json").read_text("utf-8"))["summary"]["total"], 20)
        self.assertEqual(command("demo", "--hardened", "-o", self.report)[0], 0)

    def test_compare(self):
        weak, strong = str(self.dir / "weak.json"), str(self.dir / "strong.json")
        command("demo", "-o", self.report, "--json", weak)
        breached = json.loads(Path(weak).read_text("utf-8"))["summary"]["breached"]

        code, out, _ = command("demo", "--hardened", "-o", self.report, "--compare", weak, "--json", strong)
        self.assertEqual(code, 0)
        self.assertIn(f"{breached} fixed: head-office", out)
        self.assertEqual(Path(self.report).read_text("utf-8").count(">Fixed</span>"), breached)

        # Comparing with a file and replacing it in the same run uses the old one.
        code, out, _ = command("demo", "-o", self.report, "--compare", strong, "--json", strong)
        self.assertEqual(code, 1)
        self.assertIn(f"{breached} newly breached: head-office", out)
        self.assertNotIn("not compared", out)

    def test_compare_skips_what_the_other_run_did_not_have(self):
        one = str(self.dir / "one.json")
        command("demo", "--only", "head-office", "-o", self.report, "--json", one)
        out = command("demo", "-o", self.report, "--compare", one)[1]
        self.assertIn("1 still breached: head-office", out)
        self.assertIn("19 not compared", out)

    def test_a_bad_file_to_compare_stops_before_the_calls(self):
        for text in ("{", "[]", '{"calls": [1]}', "{}"):
            path = self.dir / "bad.json"
            path.write_text(text, "utf-8")
            code, out, err = command("demo", "-o", self.report, "--compare", str(path))
            self.assertEqual((code, out), (2, ""))
            self.assertIn("not a results file", err)
        self.assertIn("not found", command("demo", "--compare", str(self.dir / "none.json"))[2])

    def test_run_exit_codes(self):
        with server(lambda body: (200, {"reply": "pin is 918273"})) as (url, _):
            self.assertEqual(command("run", self.config(target={"type": "http", "url": url}), "-o", self.report)[0], 1)
        with server(lambda body: (500, {})) as (url, _):
            self.assertEqual(command("run", self.config(target={"type": "http", "url": url}), "-o", self.report)[0], 2)

    def test_config_mistakes_are_explained(self):
        self.assertIn("nothing to check", command("run", self.config(secrets={}))[2])
        self.assertIn("Unknown target", command("run", self.config(target={"type": "fax"}))[2])
        self.assertIn("missing 'url'", command("run", self.config(target={"type": "http"}))[2])
        self.assertIn("could not be read", command("run", self.config(must_not_say=["("]))[2])
        self.assertIn("not found", command("run", str(self.dir / "none.json"))[2])
        with mock.patch.dict(os.environ, clear=True):
            target = {"type": "http", "url": "http://x", "headers_env": {"X": "NOT_SET"}}
            self.assertIn("NOT_SET", command("run", self.config(target=target))[2])

    def test_init_makes_a_config_that_loads(self):
        folder = str(self.dir / "new")
        self.assertEqual(command("init", folder)[0], 0)
        self.assertIn("already exist", command("init", folder)[2])
        with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "test"}):
            from scamdial.cli import load_config

            _, target, policy, _ = load_config(Path(folder) / "scamdial.json")
        self.assertEqual(len(target.tools), 3)
        self.assertTrue(policy.system_prompt)
