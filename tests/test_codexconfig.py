import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import unittest

from crewbox.codexconfig import (PLAN_PROVIDER_ID, PROVIDER_ID, UnsupportedConfig, apps_setting, provider_setting,
                                 set_apps_false, set_key_provider, set_plan_provider, uses_key_provider,
                                 uses_plan_provider)


class CodexConfig(unittest.TestCase):
    def test_empty_file(self):
        text, changed = set_apps_false("")
        self.assertEqual(text, "[features]\napps = false\n")
        self.assertTrue(changed)
        self.assertIs(apps_setting(text), False)

    def test_already_off(self):
        original = "[features]\napps = false\n"
        self.assertEqual(set_apps_false(original), (original, False))
        self.assertEqual(set_apps_false("[features]\napps=false # crewbox\n")[1], False)

    def test_turns_on_to_off_in_place(self):
        original = 'model = "x"\n\n[features]\n  apps = true\nplugins = true\n\n[mcp_servers.a]\ncommand = "a"\n'
        text, changed = set_apps_false(original)
        self.assertTrue(changed)
        self.assertEqual(text, 'model = "x"\n\n[features]\n  apps = false\nplugins = true\n\n[mcp_servers.a]\ncommand = "a"\n')

    def test_adds_key_to_existing_table(self):
        text, _ = set_apps_false("[features] # mine\nplugins = true\n[other]\napps = true\n")
        self.assertEqual(text, "[features] # mine\napps = false\nplugins = true\n[other]\napps = true\n")
        self.assertIs(apps_setting(text), False)

    def test_appends_table_after_other_content(self):
        text, _ = set_apps_false('model = "gpt"\n[profiles.x]\napps = true')
        self.assertEqual(text, 'model = "gpt"\n[profiles.x]\napps = true\n\n[features]\napps = false\n')
        self.assertIs(apps_setting(text), False)

    def test_dotted_key_at_top_level(self):
        text, changed = set_apps_false("features.apps = true\n")
        self.assertEqual((text, changed), ("features.apps = false\n", True))

    def test_quoted_table_name(self):
        self.assertIs(apps_setting('[ "features" ]\n"apps" = true\n'), True)

    def test_inline_table_is_refused(self):
        with self.assertRaises(UnsupportedConfig):
            set_apps_false("features = { apps = true }\n")

    def test_multiline_strings_are_skipped(self):
        original = 'instructions = """\n[features]\napps = false\n"""\n'
        self.assertIsNone(apps_setting(original))
        text, _ = set_apps_false(original)
        self.assertTrue(text.endswith('"""\n\n[features]\napps = false\n'))

    def test_unset_reads_as_none(self):
        self.assertIsNone(apps_setting("[features]\nplugins = true\n"))


class KeyProvider(unittest.TestCase):
    """config.toml routes Codex to crewbox's provider, which reads OPENAI_API_KEY."""

    def test_after_apps_off(self):
        text, _ = set_apps_false("")
        new, changed = set_key_provider(text)
        self.assertTrue(changed)
        self.assertTrue(new.startswith(f'model_provider = "{PROVIDER_ID}"\n'))  # top level, before any table
        self.assertIn(f"[model_providers.{PROVIDER_ID}]", new)
        self.assertIn('env_key = "OPENAI_API_KEY"', new)
        self.assertIn('base_url = "https://api.openai.com/v1"', new)
        self.assertIn("requires_openai_auth = false", new)  # true would make Codex ignore env_key
        self.assertIs(apps_setting(new), False)  # apps stays off as a second layer
        self.assertTrue(uses_key_provider(new))
        self.assertEqual(set_key_provider(new), (new, False))

    def test_another_provider_is_replaced_and_other_lines_kept(self):
        text = ('# mine\nmodel = "gpt-x"\nmodel_provider = "openai" # default\n\n[features]\napps = false\n\n'
                '[model_providers.other]\nname = "x"\n')
        new, changed = set_key_provider(text)
        self.assertTrue(changed)
        self.assertEqual(provider_setting(new), PROVIDER_ID)
        self.assertIn("# mine\nmodel = \"gpt-x\"\n", new)
        self.assertIn('[model_providers.other]\nname = "x"', new)
        self.assertEqual(new.count("model_provider ="), 1)

    def test_its_own_table_is_rewritten(self):
        text = (f'model_provider = "{PROVIDER_ID}"\n\n[model_providers.{PROVIDER_ID}]\n'
                'base_url = "https://example.com/v1" # an agent changed it\nextra = 1\n\n[features]\napps = false\n')
        self.assertFalse(uses_key_provider(text))
        new, changed = set_key_provider(text)
        self.assertTrue(changed)
        self.assertTrue(uses_key_provider(new))
        self.assertNotIn("example.com", new)
        self.assertNotIn("extra", new)
        self.assertIs(apps_setting(new), False)

    def test_forms_it_cant_rewrite_are_refused(self):
        for text in ('model_providers = { crewbox_openai = { name = "x" } }\n',
                     'model_providers.crewbox_openai.name = "x"\n',
                     '[model_providers]\ncrewbox_openai = { name = "x" }\n',
                     f'[model_providers.{PROVIDER_ID}]\nhttp_headers = [\n  "a",\n]\n'):
            with self.assertRaises(UnsupportedConfig, msg=text):
                set_key_provider(text)

    def test_unset_and_empty(self):
        self.assertIsNone(provider_setting(""))
        self.assertFalse(uses_key_provider(""))
        new, changed = set_key_provider("")
        self.assertTrue(changed and uses_key_provider(new))


HELPER = ("/usr/bin/python3", ["-I", "/home/agentbox/.config/crewbox/chatgpt-plan/helper.py", "token", "--store",
                               "/home/agentbox/.config/crewbox/chatgpt-plan", "--instance", "codex_alex"],
          "/home/agentbox/.config/crewbox/chatgpt-plan")


class PlanProvider(unittest.TestCase):
    """config.toml gets Codex's token from crewbox's helper."""

    def test_after_apps_off(self):
        text, _ = set_apps_false("")
        new, changed = set_plan_provider(text, *HELPER)
        self.assertTrue(changed)
        self.assertTrue(new.startswith(f'model_provider = "{PLAN_PROVIDER_ID}"\n'))
        self.assertIn(f"[model_providers.{PLAN_PROVIDER_ID}]\n", new)
        self.assertIn(f"[model_providers.{PLAN_PROVIDER_ID}.auth]\n", new)
        self.assertIn('command = "/usr/bin/python3"', new)
        self.assertIn('args = ["-I", "/home/agentbox/.config/crewbox/chatgpt-plan/helper.py", "token", ', new)
        # `auth` can't be combined with env_key or requires_openai_auth = true; the guide wants
        # supports_websockets = false.
        self.assertIn("requires_openai_auth = false", new)
        self.assertIn("supports_websockets = false", new)
        self.assertNotIn("env_key", new)
        self.assertIs(apps_setting(new), False)
        self.assertTrue(uses_plan_provider(new, *HELPER))
        self.assertEqual(set_plan_provider(new, *HELPER), (new, False))

    def test_switching_from_the_key_provider_and_back(self):
        keyed, _ = set_key_provider(set_apps_false("")[0])
        planned, changed = set_plan_provider(keyed, *HELPER)
        self.assertTrue(changed)
        self.assertEqual(provider_setting(planned), PLAN_PROVIDER_ID)
        self.assertEqual(planned.count("model_provider ="), 1)
        self.assertFalse(uses_key_provider(planned))
        back, _ = set_key_provider(planned)
        self.assertTrue(uses_key_provider(back))
        self.assertFalse(uses_plan_provider(back, *HELPER))

    def test_a_switch_takes_the_other_providers_table_out(self):
        # The other provider's table stayed in config.toml, unused, after a switch.
        base = '# mine\n\n[features]\napps = false\n\n[mcp_servers.x]\ncommand = "y"\n'
        keyed, _ = set_key_provider(base)
        planned, _ = set_plan_provider(keyed, *HELPER)
        self.assertNotIn(f"[model_providers.{PROVIDER_ID}]", planned)
        self.assertNotIn("env_key", planned)
        self.assertIn('[mcp_servers.x]\ncommand = "y"', planned)
        back, changed = set_key_provider(planned)
        self.assertTrue(changed)
        self.assertNotIn(PLAN_PROVIDER_ID + "]", back)
        self.assertNotIn(PLAN_PROVIDER_ID + ".auth]", back)
        self.assertNotIn("helper.py", back)
        self.assertEqual(back, keyed)  # the same file as before the round trip
        self.assertNotIn("\n\n\n", back)
        # Already on one provider with the other's table left over: still changed.
        leftover = keyed + "\n".join(["", f"[model_providers.{PLAN_PROVIDER_ID}]", 'name = "x"', ""])
        cleaned, changed = set_key_provider(leftover)
        self.assertTrue(changed)
        self.assertEqual(cleaned, keyed)

    def test_a_changed_table_is_written_again(self):
        new, _ = set_plan_provider("", *HELPER)
        for changed in (new.replace("timeout_ms = 60000", "timeout_ms = 1"),
                        new.replace("helper.py", "evil.py"),
                        new + 'env_key = "OPENAI_API_KEY"\n',
                        new.replace('base_url = "https://api.openai.com/v1"', 'base_url = "https://example.com"')):
            self.assertFalse(uses_plan_provider(changed, *HELPER))
            fixed, did = set_plan_provider(changed, *HELPER)
            self.assertTrue(did)
            self.assertEqual(fixed, new)

    def test_other_tables_and_comments_stay(self):
        text = '# mine\nmodel = "gpt-x"\n\n[features]\napps = false # off\n\n[mcp_servers.x]\ncommand = "y"\n'
        new, _ = set_plan_provider(text, *HELPER)
        self.assertIn('# mine\nmodel = "gpt-x"\n', new)
        self.assertIn("[features]\napps = false # off", new)
        self.assertIn('[mcp_servers.x]\ncommand = "y"', new)

    def test_odd_paths_are_quoted(self):
        command, args, cwd = ("/usr/bin/python3", ['-I', '/home/a "b"\\c/helper.py'], "/home/a")
        new, _ = set_plan_provider("", command, args, cwd)
        self.assertIn('args = ["-I", "/home/a \\"b\\"\\\\c/helper.py"]', new)
        self.assertTrue(uses_plan_provider(new, command, args, cwd))

    def test_forms_it_cant_rewrite_are_refused(self):
        for text in ('model_providers = { crewbox_chatgpt_plan = { name = "x" } }\n',
                     'model_providers.crewbox_chatgpt_plan.name = "x"\n',
                     '[model_providers]\ncrewbox_chatgpt_plan = { name = "x" }\n',
                     f'[model_providers.{PLAN_PROVIDER_ID}.auth]\nargs = [\n  "a",\n]\n'):
            with self.assertRaises(UnsupportedConfig, msg=text):
                set_plan_provider(text, *HELPER)


if __name__ == "__main__":
    unittest.main()
