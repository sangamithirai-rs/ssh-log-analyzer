import unittest
from datetime import timedelta

from analyzer import analyze, read_events


def run(filename):
    events = read_events(filename)
    return analyze(events, 3, 3, timedelta(minutes=5))


class TestAnalyzer(unittest.TestCase):
    def test_attack_raises_three_alerts(self):
        self.assertEqual(len(run("attack_sample.log")), 3)

    def test_normal_raises_no_alerts(self):
        self.assertEqual(run("normal_sample.log"), [])


if __name__ == "__main__":
    unittest.main()
