"""`crewbox project add`'s GitHub token prompt: stars on screen, nothing but the token stored."""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import contextlib
import io
import unittest
from unittest import mock

from crewbox import project_add
from crewbox.ui import CrewboxError

TOKEN = "github_pat_" + "A1b2_" * 16


class TokenPrompt(unittest.TestCase):
    def setUp(self):
        self.agent = mock.Mock(user="agentbox")
        self.agent.stat.return_value = {"/t/token": None}
        self.paths = mock.Mock(token="/t/token", tokens="/t")
        patcher = mock.patch.object(project_add, "check_token")
        self.check = patcher.start()
        self.addCleanup(patcher.stop)

    def store(self, pasted):
        with mock.patch.object(project_add, "ask_pasted_secret", return_value=pasted) as asked, \
                contextlib.redirect_stdout(io.StringIO()):
            result = project_add.store_token(self.agent, self.paths, "alex/repo", new_token=False)
        self.assertIn("shown as *", asked.call_args.args[0])
        return result

    def test_a_wrapped_paste_is_stored_as_one_line(self):
        self.assertTrue(self.store(f" {TOKEN[:30]}\n{TOKEN[30:]} \r\n"))
        self.check.assert_called_once_with(TOKEN, "alex/repo")
        self.agent.write_file.assert_called_once_with("/t/token", TOKEN + "\n", mode=0o600)

    def test_nothing_given_stores_nothing(self):
        with self.assertRaises(CrewboxError):
            self.store("  \n")
        self.agent.write_file.assert_not_called()


if __name__ == "__main__":
    unittest.main()
