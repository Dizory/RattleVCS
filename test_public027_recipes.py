"""Read-only structural QA for sample offline Compose jobs; no Docker required."""
from pathlib import Path
import unittest


class PublicRecipes(unittest.TestCase):
    def test_offline_jobs_require_explicit_mounts(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("Optional PyYAML is required to check local Compose shape")
        recipes = sorted((Path(__file__).resolve().parent/"examples"/"offline").glob("*.yaml"))
        self.assertEqual(len(recipes), 17)
        for recipe in recipes:
            with self.subTest(recipe=recipe.name):
                data=yaml.safe_load(recipe.read_text())
                service,=data["services"].values()
                self.assertEqual(service["network_mode"],"none")
                self.assertEqual(service["pull_policy"],"never")
                self.assertEqual(service["user"],"65532:65532")
                self.assertEqual(service["cap_drop"],["ALL"])
                self.assertTrue(service["read_only"])
                self.assertFalse({"ports","privileged","build","env_file","secrets"}.intersection(service))
                names=set()
                for mount in service["volumes"]:
                    source=data["volumes"][mount["source"]]
                    self.assertRegex(source["name"],r"^\$\{RV_[A-Z_]+_VOLUME:\?")
                    self.assertNotIn(source["name"],names)
                    names.add(source["name"])
                    if mount["target"].startswith(("/source-","/candidate-")):
                        self.assertTrue(source["external"])
                        self.assertTrue(mount["read_only"] and mount["volume"]["nocopy"])
                    else:
                        self.assertFalse(source.get("external",False))
                        self.assertNotIn("read_only", mount)


if __name__=="__main__":unittest.main()
