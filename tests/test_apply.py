"""apply.settings and apply.service_env write what is there after the restart gate."""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import json
import unittest
from unittest import mock

from crewbox import apply, t3settings


class FakeAgent:
    """Files in a dict; just enough of Agentbox for apply's steps."""

    user = "agentbox"
    home = "/home/agentbox"

    def __init__(self, files):
        self.files = dict(files)
        self.writes = []

    def read_file(self, path):
        return self.files.get(path)

    def write_file(self, path, content, mode=0o600, backup=False):
        self.files[path] = content
        self.writes.append(path)
        return None

    def stat(self, *paths):
        return {p: ({"mode": 0o600, "dir": False, "size": len(self.files[p])} if p in self.files else None)
                for p in paths}


SETTINGS = t3settings.settings_path(FakeAgent.home)
SERVICE_ENV = t3settings.service_env_path(FakeAgent.home)


class FriendChangesDuringTheWait:
    """A gate that, while it "waits", lets someone else change the file."""

    def __init__(self, agent, path, content):
        self.agent, self.path, self.content = agent, path, content
        self.cleared = 0

    def clear(self, why, changed_already=False):
        self.cleared += 1
        self.agent.files[self.path] = self.content


@mock.patch.multiple(apply, plan=mock.DEFAULT, done=mock.DEFAULT, changed=mock.DEFAULT)
class AfterTheWait(unittest.TestCase):
    def test_settings_keep_a_change_made_while_waiting(self, **_):
        agent = FakeAgent({SETTINGS: json.dumps({"providerInstances": {}})})
        friend = {"providerInstances": {}, "theme": "dark"}  # a friend changes a setting in T3 meanwhile
        gate = FriendChangesDuringTheWait(agent, SETTINGS, json.dumps(friend))
        self.assertTrue(apply.settings(agent, gate=gate))
        written = json.loads(agent.files[SETTINGS])
        self.assertEqual(written["theme"], "dark")
        self.assertTrue(written["linkedEnvironmentsEnabled"])
        self.assertEqual(gate.cleared, 1)

    def test_settings_already_right_after_the_wait(self, **_):
        agent = FakeAgent({SETTINGS: "{}"})
        done_by_someone, _ = t3settings.ensure_crewbox_settings({})
        gate = FriendChangesDuringTheWait(agent, SETTINGS, json.dumps(done_by_someone))
        self.assertFalse(apply.settings(agent, gate=gate))
        self.assertEqual(agent.writes, [])

    def test_service_env_keeps_a_line_added_while_waiting(self, **_):
        agent = FakeAgent({SERVICE_ENV: "DO_NOT_TRACK=1\n"})
        gate = FriendChangesDuringTheWait(agent, SERVICE_ENV, "DO_NOT_TRACK=1\nT3CODE_LAN=false\n")
        self.assertTrue(apply.service_env(agent, {"GH_TOKEN": "x"}, label="GH_TOKEN", gate=gate))
        self.assertEqual(agent.files[SERVICE_ENV], "DO_NOT_TRACK=1\nT3CODE_LAN=false\nGH_TOKEN=x\n")


if __name__ == "__main__":
    unittest.main()
