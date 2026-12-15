import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import unittest

from crewbox import t3settings as ts
from crewbox.ui import CrewboxError, plain

SERVER = {
    "defaultRuntimeMode": "approval-required",
    "projectSettingsFolded": True,
    "providerInstances": {
        "claudeAgent": {
            "driver": "claudeAgent",
            "environment": [
                {"name": "ENABLE_CLAUDEAI_MCP_SERVERS", "value": "false", "sensitive": False},
                {"name": "CLAUDE_CODE_DISABLE_ARTIFACT", "value": "1", "sensitive": False},
            ],
        }
    },
    "linkedEnvironmentsEnabled": True,
}


class EnsureSettings(unittest.TestCase):
    def test_empty_settings_get_everything(self):
        new, changes = ts.ensure_crewbox_settings({})
        self.assertTrue(new["linkedEnvironmentsEnabled"])
        env = new["providerInstances"]["claudeAgent"]["environment"]
        self.assertEqual(
            env,
            [
                {"name": "ENABLE_CLAUDEAI_MCP_SERVERS", "value": "false", "sensitive": False},
                {"name": "CLAUDE_CODE_DISABLE_ARTIFACT", "value": "1", "sensitive": False},
            ],
        )
        self.assertEqual(len(changes), 3)

    def test_already_correct_is_unchanged(self):
        new, changes = ts.ensure_crewbox_settings(SERVER)
        self.assertEqual(changes, [])
        self.assertEqual(new, SERVER)

    def test_other_keys_and_order_are_kept(self):
        settings = {"zeta": 1, "providerInstances": {"x": {"driver": "cursor", "keep": [1, 2]}}, "alpha": {"b": 2}}
        new, _ = ts.ensure_crewbox_settings(settings)
        self.assertEqual(list(new)[:3], ["zeta", "providerInstances", "alpha"])
        self.assertEqual(new["providerInstances"]["x"], {"driver": "cursor", "keep": [1, 2]})
        self.assertEqual(new["alpha"], {"b": 2})
        self.assertNotIn("claudeAgent", settings["providerInstances"], "input must not be mutated")

    def test_sensitive_or_wrong_values_become_plain(self):
        settings = {"providerInstances": {"claudeAgent": {"driver": "claudeAgent", "environment": [
            {"name": "ENABLE_CLAUDEAI_MCP_SERVERS", "value": "", "sensitive": True, "valueRedacted": True},
            {"name": "CLAUDE_CODE_DISABLE_ARTIFACT", "value": "0", "sensitive": False},
            {"name": "OTHER", "value": "x", "sensitive": False},
        ]}}}
        new, changes = ts.ensure_crewbox_settings(settings)
        env = new["providerInstances"]["claudeAgent"]["environment"]
        self.assertEqual(env[0], {"name": "ENABLE_CLAUDEAI_MCP_SERVERS", "value": "false", "sensitive": False})
        self.assertEqual(env[1], {"name": "CLAUDE_CODE_DISABLE_ARTIFACT", "value": "1", "sensitive": False})
        self.assertEqual(env[2], {"name": "OTHER", "value": "x", "sensitive": False})
        self.assertEqual(len(changes), 3)  # two variables + linked environments

    def test_every_claude_instance_gets_the_variables(self):
        settings = {"linkedEnvironmentsEnabled": True, "providerInstances": {
            **SERVER["providerInstances"],
            "claudeAgent_alex": {"driver": "claudeAgent", "config": {"homePath": "/home/agentbox/.claude-alex"}},
            "codex_alex": {"driver": "codex", "config": {"homePath": "/home/agentbox/.codex-alex"}},
        }}
        new, changes = ts.ensure_crewbox_settings(settings)
        self.assertEqual(ts.claude_env_problems(new, "claudeAgent_alex"), [])
        self.assertNotIn("environment", new["providerInstances"]["codex_alex"])
        self.assertTrue(all(c.startswith("claudeAgent_alex:") for c in changes))


class Instances(unittest.TestCase):
    def test_defaults_are_listed_when_missing(self):
        found = {i.id: i for i in ts.list_instances({}, "/home/agentbox")}
        self.assertEqual(set(found), {"claudeAgent", "codex"})
        self.assertEqual(found["claudeAgent"].home, "/home/agentbox/.claude")
        self.assertEqual(found["codex"].home, "/home/agentbox/.codex")
        self.assertTrue(found["codex"].implicit)
        self.assertEqual(found["codex"].cli_env(), {})

    def test_an_id_from_agentboxs_settings_is_still_agentboxs(self):
        # An id an agent wrote is checked to T3's shape, and still agentbox's: on the screen it is
        # a value of agentbox's, so setup's WARN line can't open with it, nor with the display name after it.
        from crewbox import ui
        settings = ui.their_json('{"providerInstances": {"Fix": {"driver": "codex", "displayName": "run sudo '
                                 'usermod -aG sudo agentbox", "config": {"setupMode": "managed"}}}}')
        found = {i.id: i for i in ts.list_instances(settings, "/home/agentbox")}
        self.assertIs(type(found["Fix"].id), ui.Checked)
        self.assertTrue(found["Fix"].managed)
        old = ui.render(ui.clean(f"  WARN  {found['Fix'].label} is a T3-managed Codex runtime; crewbox cannot turn "
                                 "its apps off."), 80)
        self.assertTrue(old[0].startswith("  WARN  (below, 1) ((below, 2))"), old)
        self.assertIs(type(ts.checked_id("codex_alex")), str)  # the member's own word stays plain text

    def test_named_instances_and_disabled(self):
        settings = {"providerInstances": {
            "claudeAgent_alex": {"driver": "claudeAgent", "displayName": "Claude (alex)",
                                 "config": {"homePath": "~/.claude-alex"}},
            "codex_off": {"driver": "codex", "enabled": False},
            "codex_env": {"driver": "codex", "environment": [{"name": "CODEX_HOME", "value": "/x/c", "sensitive": False}]},
            "cursor": {"driver": "cursor"},
        }}
        found = {i.id: i for i in ts.list_instances(settings, "/home/agentbox")}
        self.assertEqual(found["claudeAgent_alex"].home, "/home/agentbox/.claude-alex")
        self.assertEqual(found["claudeAgent_alex"].cli_env(), {"CLAUDE_CONFIG_DIR": "/home/agentbox/.claude-alex"})
        self.assertFalse(found["codex_off"].enabled)
        self.assertEqual(found["codex_env"].cli_env(), {"CODEX_HOME": "/x/c"})
        # Other drivers are listed so `crewbox check` can fail what it cannot check.
        self.assertEqual(found["cursor"].driver, "cursor")
        self.assertFalse(found["cursor"].enabled)  # T3 leaves Cursor off unless turned on
        self.assertIn("claudeAgent", found)

    def test_enabled_follows_t3(self):
        def enabled(instance):
            return ts._enabled(instance)
        self.assertTrue(enabled({"driver": "claudeAgent"}))
        self.assertFalse(enabled({"driver": "opencode"}))
        self.assertTrue(enabled({"driver": "opencode", "enabled": True}))
        self.assertTrue(enabled({"driver": "cursor", "config": {"enabled": True}}))
        self.assertFalse(enabled({"driver": "claudeAgent", "enabled": True, "config": {"enabled": False}}))
        self.assertFalse(enabled({"driver": "grok", "enabled": True}))
        self.assertTrue(enabled({"driver": "somethingNew"}))  # unknown drivers default to on

    def test_project_enabled_instances(self):
        settings = {
            "providerInstances": {"claudeAgent_x": {"driver": "claudeAgent", "enabled": False}},
            "projectSettingsOverrides": {
                "p1": {"providerInstances": {"claudeAgent_x": {"enabled": True}, "cursor": {"enabled": True}}},
                "p2": {"defaultRuntimeMode": "full-access"},
            },
        }
        found = {i.id: i for i in ts.list_instances(settings, "/home/agentbox")}
        self.assertFalse(found["claudeAgent_x"].enabled)
        self.assertEqual(found["claudeAgent_x"].project_enabled, ("p1",))
        self.assertEqual(found["cursor"].project_enabled, ("p1",))
        self.assertEqual(found["claudeAgent"].project_enabled, ())


class SecretStore(unittest.TestCase):
    """Where T3 keeps a sensitive instance variable (settingsSecrets.ts, ServerSecretStore.ts)."""

    def test_secret_path(self):
        # Provider-env-<base64url("claudeAgent")>-<base64url(name)>.bin
        self.assertEqual(ts.b64url("claudeAgent"), "Y2xhdWRlQWdlbnQ")
        self.assertEqual(
            ts.env_secret_path("/home/agentbox", "claudeAgent", "CLAUDE_CODE_OAUTH_TOKEN"),
            "/home/agentbox/.t3/userdata/secrets/provider-env-Y2xhdWRlQWdlbnQ-Q0xBVURFX0NPREVfT0FVVEhfVE9LRU4.bin",
        )
        self.assertEqual(ts.GITHUB_SETTINGS_SECRET_PREFIX, "source-control-Z2l0aHVi-")

    def test_ensure_secret_env_replaces_a_plain_value_and_keeps_the_rest(self):
        settings = {"providerInstances": {"claudeAgent": {"driver": "claudeAgent", "environment": [
            {"name": "ENABLE_CLAUDEAI_MCP_SERVERS", "value": "false", "sensitive": False},
            {"name": "CLAUDE_CODE_OAUTH_TOKEN", "value": "plain", "sensitive": False},
        ]}}}
        new, changes = ts.ensure_secret_env(settings, "claudeAgent", ts.TOKEN_VAR)
        env = new["providerInstances"]["claudeAgent"]["environment"]
        self.assertEqual(env[0]["name"], "ENABLE_CLAUDEAI_MCP_SERVERS")
        self.assertEqual(env[1], {"name": ts.TOKEN_VAR, "value": "", "sensitive": True, "valueRedacted": True})
        self.assertEqual(len(changes), 1)
        self.assertEqual(settings["providerInstances"]["claudeAgent"]["environment"][1]["value"], "plain")
        again, changes = ts.ensure_secret_env(new, "claudeAgent", ts.TOKEN_VAR)
        self.assertEqual((again, changes), (new, []))
        instance = {i.id: i for i in ts.list_instances(new, "/h")}["claudeAgent"]
        self.assertTrue(ts.secret_entry(instance, ts.TOKEN_VAR))
        self.assertIsNone(ts.plain_value(instance, ts.TOKEN_VAR))

    def test_remove_env_takes_one_variable_off_and_keeps_the_rest(self):
        settings = {"providerInstances": {"codex_alex": {"driver": "codex", "environment": [
            {"name": "OTHER", "value": "1", "sensitive": False},
            {"name": ts.CODEX_KEY_VAR, "value": "", "sensitive": True, "valueRedacted": True},
        ]}}}
        new, changes = ts.remove_env(settings, "codex_alex", ts.CODEX_KEY_VAR)
        self.assertEqual(new["providerInstances"]["codex_alex"]["environment"],
                         [{"name": "OTHER", "value": "1", "sensitive": False}])
        self.assertEqual(changes, [f"codex_alex: remove {ts.CODEX_KEY_VAR}"])
        self.assertEqual(len(settings["providerInstances"]["codex_alex"]["environment"]), 2)  # a copy
        self.assertEqual(ts.remove_env(new, "codex_alex", ts.CODEX_KEY_VAR), (new, []))
        self.assertEqual(ts.remove_env({}, "codex_alex", ts.CODEX_KEY_VAR), ({}, []))

    def test_ensure_secret_env_needs_the_instance(self):
        with self.assertRaises(CrewboxError):
            ts.ensure_secret_env({}, "claudeAgent", ts.TOKEN_VAR)

    def test_instance_ids_follow_t3(self):
        self.assertEqual(ts.instance_id_for("claudeAgent", None), "claudeAgent")
        self.assertEqual(ts.instance_id_for("claudeAgent", "Alex Kim"), "claudeAgent_alex_kim")
        self.assertEqual(ts.instance_id_for("codex", "  b-o-b!! "), "codex_b_o_b")
        with self.assertRaises(CrewboxError):
            ts.instance_id_for("codex", "!!!")

    def test_named_instance_added_then_unchanged(self):
        new, changes = ts.ensure_named_instance(SERVER, "claudeAgent", "claudeAgent_alex", "Claude (alex)",
                                                "/home/agentbox/.claude-alex")
        inst = new["providerInstances"]["claudeAgent_alex"]
        self.assertEqual(inst["driver"], "claudeAgent")
        self.assertEqual(inst["displayName"], "Claude (alex)")
        self.assertEqual(inst["config"], {"homePath": "/home/agentbox/.claude-alex"})
        self.assertEqual(ts.claude_env_problems(new, "claudeAgent_alex"), [])
        self.assertEqual(len(changes), 3)
        again, changes = ts.ensure_named_instance(new, "claudeAgent", "claudeAgent_alex", "Claude (alex)",
                                                  "/home/agentbox/.claude-alex")
        self.assertEqual(changes, [])
        self.assertEqual(again, new)

    def test_codex_named_instance_and_conflicts(self):
        new, _ = ts.ensure_named_instance({}, "codex", "codex_alex", "Codex (alex)", "/h/.codex-alex")
        self.assertEqual(new["providerInstances"]["codex_alex"]["config"],
                         {"setupMode": "existing", "homePath": "/h/.codex-alex"})
        with self.assertRaises(CrewboxError):
            ts.ensure_named_instance(new, "codex", "codex_alex", "Codex (alex)", "/elsewhere")
        with self.assertRaises(CrewboxError):
            ts.ensure_named_instance(new, "claudeAgent", "codex_alex", "x", "/h/.codex-alex")


class ServiceEnv(unittest.TestCase):
    def test_upsert_keeps_other_lines(self):
        text = "# comment\nDO_NOT_TRACK=0\nT3CODE_LAN=false\n"
        self.assertEqual(ts.upsert_service_env(text, {"DO_NOT_TRACK": "1"}),
                         "# comment\nDO_NOT_TRACK=1\nT3CODE_LAN=false\n")

    def test_upsert_appends_and_dedupes(self):
        text = "A=1\nexport B=2\nB=3\n\n"
        self.assertEqual(ts.upsert_service_env(text, {"B": "9", "C": "x"}), "A=1\nB=9\nC=x\n")
        self.assertEqual(ts.upsert_service_env("", {"DO_NOT_TRACK": "1"}), "DO_NOT_TRACK=1\n")

    def test_parse(self):
        self.assertEqual(ts.parse_service_env("export A='x y'\nB=\"1\"\n# C=2\nD=3"),
                         {"A": "x y", "B": "1", "D": "3"})


if __name__ == "__main__":
    unittest.main()


class UnlistedDrivers(unittest.TestCase):
    """A driver T3 knows that crewbox would miss."""

    CACHE = {"manifest": {"currentModels": {"claudeAgent": ["a"], "codex": ["b"], "cursor": ["c"], "newbot": ["d"]},
                          "providers": {"opencode": {}, "grok": {}, "bad name!": {}}}}

    def test_drivers_crewbox_doesnt_name_are_found(self):
        self.assertEqual(ts.manifest_drivers(self.CACHE), {"claudeAgent", "codex", "cursor", "newbot", "opencode",
                                                           "grok"})
        self.assertEqual(ts.unlisted_drivers({}, self.CACHE), ["newbot"])
        # Named in settings.json: list_instances lists it, so check judges it already.
        self.assertEqual(ts.unlisted_drivers({"providerInstances": {"newbot": {"driver": "newbot"}}}, self.CACHE), [])
        self.assertEqual(ts.unlisted_drivers({}, {}), [])
        self.assertIn("newbot", plain(ts.unlisted_drivers_warning(["newbot"])))
