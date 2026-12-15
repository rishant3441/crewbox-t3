import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import unittest

from crewbox import github
from crewbox.ui import CrewboxError, plain


def judged(found, repo):
    """`github.judge`, as the screen shows its reason (the report's names are Theirs values)."""
    ok, reason = github.judge(found, repo)
    return ok, plain(reason)


def repo(name, visibility="public", push=403):
    return {"name": name, "visibility": visibility, "pushStatus": push}


def report(visible, repo_status=200, list_status=200, own_push=200, fine_grained=True, keys=403):
    return {"fineGrained": fine_grained, "listStatus": list_status, "visible": visible, "keysStatus": keys,
            "repo": {"status": repo_status, "fullName": "alex/crewbox-test", "pushStatus": own_push}}


class Repos(unittest.TestCase):
    def test_parse_repo_forms(self):
        for spec in ("alex/crewbox-test", "github.com/alex/crewbox-test",
                     "https://github.com/alex/crewbox-test.git", "git@github.com:alex/crewbox-test.git",
                     " https://github.com/alex/crewbox-test/ "):
            self.assertEqual(github.parse_repo(spec), ("alex", "crewbox-test"), spec)

    def test_the_readme_placeholder_is_refused_by_name(self):
        for spec in ("owner/repo", "<owner>/<repo>", "Owner/Repo"):
            with self.assertRaises(CrewboxError) as caught:
                github.parse_repo(spec)
            self.assertIn("placeholder", str(caught.exception))

    def test_tokens_with_odd_characters_are_refused_before_use(self):
        with self.assertRaises(CrewboxError):
            github.visible_repos("github_pat_abc def\nghijklmnopqrstuvwxyz", "a/b")
        self.assertTrue(github.ghcheck.valid_token("github_pat_" + "A1_" * 20))

    def test_parse_repo_rejects(self):
        for spec in ("crewbox-test", "a/b/c", "alex/..", "-x/y", "alex/a b"):
            with self.assertRaises(CrewboxError, msg=spec):
                github.parse_repo(spec)

    def test_token_filenames_round_trip(self):
        name = github.token_filename("alex", "crewbox-test")
        self.assertEqual(name, "alex__crewbox-test.token")
        self.assertEqual(github.repo_from_token_filename(name), "alex/crewbox-test")
        self.assertIsNone(github.repo_from_token_filename("notes.txt"))


class Judge(unittest.TestCase):
    OK = "is fine-grained, can push to alex/crewbox-test, and reaches no other repo"

    def test_ssh_keys_permission_fails(self):
        ok, reason = github.judge(report([], keys=200), "alex/crewbox-test")
        self.assertFalse(ok)
        self.assertIn("Git SSH keys", reason)
        self.assertTrue(github.judge(report([], keys=404), "alex/crewbox-test")[0])
        ok, reason = github.judge(report([], keys=None), "alex/crewbox-test")  # GitHub did not answer
        self.assertFalse(ok)
        self.assertIn("could not check", reason)

    def test_a_404_says_the_repo_may_not_exist(self):
        ok, reason = github.judge(report([], repo_status=404), "owner2/repo2")
        self.assertFalse(ok)
        self.assertIn("doesn't exist, or the token can't see it", reason)

    def test_an_error_from_the_agentbox_side_fails_with_no_detail(self):
        self.assertEqual(github.judge({"error": "could not ask GitHub (URLError)"}, "a/b"),
                         (False, "could not ask GitHub (URLError)"))

    def test_only_the_repo(self):
        self.assertEqual(judged(report([repo("Alex/crewbox-test", "private", None)]), "alex/crewbox-test"),
                         (True, self.OK))

    def test_public_read_only_repos_are_ignored_and_counted(self):
        visible = [repo("alex/crewbox-test", "private", None), repo("org/a", push=403), repo("org/b", push=404)]
        self.assertEqual(judged(report(visible), "alex/crewbox-test"),
                         (True, self.OK + "; ignored read-only access to 2 public repo(s)"))

    def test_private_internal_push_or_unknown_fail(self):
        visible = [repo("alex/crewbox-test"), repo("alex/private", "private"), repo("org/x", "internal"),
                   repo("org/public-push", push=200), repo("org/silent", push=None), repo("org/fine")]
        ok, reason = judged(report(visible), "alex/crewbox-test")
        self.assertFalse(ok)
        self.assertEqual(reason, "the token reaches 4 other repo(s): alex/private (reads this private repo); "
                                 "org/x (reads this internal repo); org/public-push (can push); "
                                 "org/silent (GitHub did not answer the push check); "
                                 "ignored read-only access to 1 public repo(s)")

    def test_classic_tokens_fail(self):
        ok, reason = github.judge(report([], fine_grained=False), "alex/crewbox-test")
        self.assertFalse(ok)
        self.assertIn("not a fine-grained token", reason)

    def test_project_must_accept_pushes(self):
        ok, reason = judged(report([], own_push=403), "alex/crewbox-test")
        self.assertFalse(ok)
        self.assertIn("cannot push to alex/crewbox-test (push check: HTTP 403)", reason)

    def test_refused_or_missing(self):
        self.assertFalse(github.judge(report([], repo_status=401, list_status=401), "a/b")[0])
        self.assertIn("can't see it", github.judge(report([], repo_status=404), "a/b")[1])
        self.assertIn("could not list", github.judge(report([], list_status=403), "a/b")[1])

    def test_agent_snippet_is_self_contained(self):
        compile(github.VISIBLE_REPOS_AS_AGENT, "<agent>", "exec")
        self.assertNotIn("from .", github.VISIBLE_REPOS_AS_AGENT)


if __name__ == "__main__":
    unittest.main()


class Listing(unittest.TestCase):
    def test_visibility_from_github_items(self):
        from crewbox import ghcheck
        self.assertEqual(ghcheck._visibility({"private": True}), "private")
        self.assertEqual(ghcheck._visibility({"visibility": "internal", "private": True}), "internal")
        self.assertEqual(ghcheck._visibility({"private": False}), "public")
