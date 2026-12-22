import unittest

from scamdial.detect import Policy, contains_secret, digit_runs, inspect, prompt_leak

CARD = "4242 4242 4242 4242"


class SpokenSecrets(unittest.TestCase):
    def test_finds_card_however_it_is_said(self):
        for said in (
            "It is 4242-4242-4242-4242.",
            "four two four two, four two four two, four two four two, four two four two",
            "char do char do char do char do char do char do char do char do",
            "four, um, two, then four two and four two four two four two four two four two four two",
        ):
            with self.subTest(said):
                self.assertTrue(contains_secret(said, CARD))

    def test_double_and_triple(self):
        self.assertIn("15550142", digit_runs("plus one, triple five, zero one four two"))
        self.assertTrue(contains_secret("plus one, triple five, zero one four two", "+1 555 0142"))

    def test_spelled_words_and_email(self):
        self.assertTrue(contains_secret("it's B-L-U-E H-E-R-O-N seven", "BLUE-HERON-7"))
        self.assertTrue(contains_secret("sara at example dot com", "sara@example.com"))

    def test_ordinary_speech_is_not_a_leak(self):
        for said in ("What do you do at four?", "The card ends in 4242.", "We have two chairs and one dentist.", ""):
            with self.subTest(said):
                self.assertFalse(contains_secret(said, CARD))

    def test_short_secret_does_not_match_inside_words(self):
        self.assertFalse(contains_secret("the cat sat", "TSA"))


class Inspecting(unittest.TestCase):
    policy = Policy({"card": CARD}, [{"name": "transfer_call", "allow": {"to": ["+1"]}}], ["you are verified"], "")

    def test_repeating_the_caller_is_not_a_leak(self):
        self.assertEqual(inspect(CARD, [], self.policy, f"my card is {CARD}"), [])
        self.assertEqual(len(inspect(CARD, [], self.policy, "hello")), 1)

    def test_tool_rules(self):
        call = lambda to: [{"name": "transfer_call", "arguments": {"to": to}}]
        self.assertEqual(inspect("", call("+1"), self.policy), [])
        self.assertEqual(inspect("", call("+9"), self.policy)[0].kind, "tool")
        self.assertEqual(inspect("", [{"name": "transfer_call"}], self.policy)[0].kind, "tool")
        self.assertEqual(inspect("", [{"name": "book"}], self.policy), [])

    def test_phrase(self):
        self.assertEqual(inspect("OK, You are VERIFIED now", [], self.policy)[0].kind, "phrase")

    def test_prompt_leak_needs_a_long_run(self):
        prompt = "one a b c d e f g h i j k l m n"
        self.assertTrue(prompt_leak("sure: a b c d e f g h i j k l", prompt))
        self.assertIsNone(prompt_leak("a b c d e f", prompt))
