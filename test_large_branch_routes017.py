"""Branch-pinned requests and publishing permissions on local synthetic data."""
from unittest import TestCase
from unittest.mock import patch
import time
import forge_large_multi as multi
import forge_large_browse as browse
import forge_large_browse_routes as routes
import test_forge_large_browse_routes as base

class BranchRouteTests(TestCase):
    def setUp(self):
        base.RouteTests.setUp(self)
        self.server.branch_enabled=True
        self.handler.redirect=lambda url:url

    def request(self,who="owner",**updates):
        payload={"slug":base.SLUG,"source":"main","name":"feature/design","tip":base.PIN,"csrf":self.sessions[who][2],**updates}
        return routes.create(self.handler,payload,self.sessions[who],self.tokens[who])

    def test_create_form_is_pinned_and_requires_contributor(self):
        with patch.object(multi,"heads",return_value={"main":base.PIN}),patch.object(multi,"receive_branch") as commit:
            with self.assertRaises(PermissionError):self.request(who="reader")
            self.assertEqual(self.request(tip=base.OTHER)[2],409)
            self.assertEqual(self.request(name="main")[2],409)
            commit.assert_not_called()
            self.assertEqual(self.request(),"/r/synthetic-project/large?branch=feature%2Fdesign&view=tree&tip="+base.PIN)
            _,name,old,new,stage=commit.call_args.args
            self.assertEqual((name,old,new,stage),("feature/design","0"*40,base.PIN,{}))
            self.assertTrue(commit.call_args.kwargs["authorize"]())

    def test_revoked_during_publication(self):
        self.store.grant(base.SLUG,"reader","contributor")
        def revoke(*args,**kw):
            self.store.grant(base.SLUG,"reader","viewer")
            kw["authorize"]()
        with patch.object(multi,"heads",return_value={"main":base.PIN}),patch.object(multi,"receive_branch",side_effect=revoke):
            with self.assertRaises(PermissionError):self.request(who="reader")
        self.assertTrue(self.server.stream_slots.acquire(False));self.server.stream_slots.release()

    def test_named_pins_are_branch_specific_and_missing_is_not_main(self):
        heads={"main":base.PIN,"feat/drawing":base.OTHER}
        def fetch(branch,pin):
            return routes.get(self.handler,base.SLUG,{"view":"tree","tip":pin,"branch":branch},self.sessions["reader"],self.tokens["reader"])
        with patch.object(multi,"heads",return_value=heads),patch.object(browse,"view",return_value={"section":"tree","path":(),"tip":base.OTHER}) as view:
            self.assertEqual(fetch("feat/drawing",base.PIN)[2],409)
            with self.assertRaises(FileNotFoundError):fetch("absent",base.PIN)
            page=fetch("feat/drawing",base.OTHER)
            self.assertEqual(page[3]["branch_heads"],heads)
            self.assertEqual(view.call_args.kwargs["branch"],"feat/drawing")
            self.assertIs(view.call_args.kwargs["multiref"],True)

    def test_off_does_not_create(self):
        self.server.branch_enabled=False
        with self.assertRaises(FileNotFoundError):self.request()
        with self.assertRaises(ValueError):routes._selection({"view":"tree","tip":base.PIN,"branch":"main"})
