"""Local synthetic browser exercises actual .29 owner translation surfaces."""
import ast
import os
import re
import shutil
from pathlib import Path
import ssl
import tempfile
import threading
import unittest

import forge_catalogue
import forge_server
import forge_webhook_routes as hook_ui
import forge_webhooks as hooks
from test_forge_agent_identity_browser import _cert


ROOT=Path(__file__).resolve().parent
CHROMIUM=os.environ.get("RV_TEST_CHROMIUM") or shutil.which("chromium") or shutil.which("chromium-browser")
SLUG="owner-language"
PASSWORD="Synthetic language fixture password"


def owner_catalog_keys():
    """Exact catalog coverage for static strings and bounded dynamic labels."""
    import forge_agent_identity_routes as agents
    import forge_wake_ui as wake

    files=("forge_ui.py","forge_ui_i18n_notes.py","forge_agent_identity_routes.py",
           "forge_wake_ui.py","forge_webhook_routes.py")
    keys=set()
    for name in files:
        for node in ast.walk(ast.parse((ROOT/name).read_text())):
            if (isinstance(node,ast.Constant) and isinstance(node.value,str)
                    and not node.value.endswith("_") and re.fullmatch(r"owner(?:\.[a-z_]+)+",node.value)):
                keys.add(node.value)
    keys.update(agents._SCOPE_NAMES.values())
    keys.update("owner.wake.event."+kind for kind in {*wake._LABELS,*wake._MENTION_LABELS})
    keys.update("owner.wake.state_"+state for state in (*wake._STATES,"unknown"))
    keys.update("owner.hooks."+state for state in ("queued","leased","delivered","dead","cancelled","unavailable"))
    keys.update("owner.access."+level for level in ("viewer","contributor"))
    return keys


class OwnerI18n(unittest.TestCase):
    def test_owner_catalog_has_exact_declared_keys_and_bilingual_text(self):
        import forge_i18n as i18n
        catalog,_=i18n.catalogs()
        keys=owner_catalog_keys()
        self.assertEqual({k for k in catalog["en"] if k.startswith("owner.")},keys)
        self.assertEqual({k for k in catalog["ru"] if k.startswith("owner.")},keys)
        self.assertTrue(all(not re.search("[А-Яа-яЁё]",catalog["en"][k]) for k in keys))


    def test_real_english_owners_can_use_localized_forms_and_russian_still_works(self):
        try:
            from playwright.sync_api import sync_playwright
        except ModuleNotFoundError:
            self.skipTest("Playwright unavailable")
        if not CHROMIUM: self.skipTest("install Chromium or set RV_TEST_CHROMIUM")
        browser_binary=Path(CHROMIUM)
        if not browser_binary.is_file():
            self.skipTest("local Chromium unavailable")
        work=Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv-owner-language-")))
        root=work/"forge"
        root.mkdir(mode=0o700)
        cert,key=_cert(work)
        server=self.enterContext(forge_server.make_server(
            root,("127.0.0.1",0),"https://127.0.0.1",discussions_enabled=True,
            ui_i18n_enabled=True,ui_default_locale="ru"))
        server.origin=f"https://127.0.0.1:{server.server_port}"
        transport=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        transport.load_cert_chain(cert,key)
        server.socket=transport.wrap_socket(server.socket,server_side=True)
        server.store.bootstrap("owner",PASSWORD)
        forge_catalogue.create(root,server.store,SLUG)
        # Instantiate only the owner UI/store; never attach or wake a worker.
        endpoint=hooks.Endpoint("synthetic","https://fixture.example/forge/updates","9.9.9.9")
        server.webhooks,_=hook_ui.make(server,targets=(endpoint,),
                                      signing_key=hooks.SigningKey(bytes(range(32))),enabled=True)
        thread=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.03},daemon=True)
        thread.start()
        self.addCleanup(thread.join,3)
        self.addCleanup(server.shutdown)
        with sync_playwright() as playwright:
            browser=playwright.chromium.launch(executable_path=str(browser_binary),args=["--disable-dev-shm-usage"])
            try:
                self._english(browser,server)
                self._russian(browser,server)
            finally:
                browser.close()

    def _context(self,browser,server,width):
        ctx=browser.new_context(ignore_https_errors=True,viewport={"width":width,"height":820})
        def local_only(route):
            route.continue_() if route.request.url.startswith(server.origin+"/") else route.abort()
        ctx.route("**/*",local_only)
        return ctx

    def _goto(self,page,base,path,heading):
        self.assertEqual(page.goto(base+path).status,200)
        self.assertTrue(page.get_by_role("heading",name=heading,exact=True).first.is_visible())

    def _submit(self,page,selector,button,action,status):
        form=page.locator(selector).first
        with page.expect_response(lambda reply:reply.request.method=="POST" and reply.url.endswith(action)) as response:
            form.get_by_role("button",name=button,exact=True).click()
        self.assertEqual(response.value.status,status)
        self.assertIn("no-store",response.value.headers["cache-control"])

    def _english(self,browser,service):
        context=self._context(browser,service,1280);base=service.origin
        repo=f"/r/{SLUG}";agents=repo+"/settings/agents";wake=repo+"/settings/wake";web=repo+"/webhooks"
        try:
            page=context.new_page();page.set_default_timeout(5000)
            page.goto(base)
            page.locator('form[action="/locale"] select[name="locale"]').select_option("en")
            page.get_by_role("button",name="Применить язык",exact=True).click()
            page.get_by_role("button",name="Sign in",exact=True).wait_for()
            page.get_by_label("Username").fill("owner")
            page.get_by_label("Password").fill(PASSWORD)
            page.get_by_role("button",name="Sign in",exact=True).click()
            page.get_by_role("heading",name="Repositories",exact=True).wait_for()
            self._goto(page,base,"/settings","Access")
            users=page.locator('form[action="/users"]')
            users.get_by_label("Username").fill("writer")
            users.get_by_label("Password").fill(PASSWORD)
            users.get_by_label("Role").select_option("writer")
            self._submit(page,'form[action="/users"]',"Add","/users",303)
            page.get_by_text("writer",exact=True).first.wait_for()
            self.assertEqual(service.store.verify("writer",PASSWORD),"writer")

            self._goto(page,base,repo+"/settings","Repository settings")
            acl=page.locator('form.acl-form')
            self.assertTrue(acl.locator("label").first.inner_text().startswith("User"))
            acl.locator('select[name="username"]').select_option("writer")
            acl.locator('select[name="level"]').select_option("contributor")
            self._submit(page,"form.acl-form","Save access","/access",303)
            self.assertEqual(service.store.access("writer",SLUG),"contributor")
            self.assertTrue(page.get_by_role("link",name="Agent access (MCP and API)",exact=True).is_visible())
            self.assertEqual(page.locator("[data-ui-partial]").count(),0)

            self._goto(page,base,"/tokens","Git tokens")
            pat=page.locator('form[action="/tokens/issue"]')
            pat.locator('select[name="slug"]').select_option(SLUG)
            pat.get_by_label("Label",exact=True).fill("Synthetic PAT label")
            self._submit(page,'form[action="/tokens/issue"]',"Create token","/tokens/issue",200)
            page.get_by_role("heading",name="Token created",exact=True).wait_for()
            self.assertEqual(page.locator(".token-secret").count(),1)
            page.get_by_role("link",name="Back to tokens",exact=True).click()
            page.get_by_text("Synthetic PAT label",exact=True).wait_for()
            self.assertEqual(page.locator(".token-secret").count(),0)
            self._submit(page,'form[action="/tokens/revoke"]',"Revoke token: Synthetic PAT label","/tokens/revoke",303)
            page.get_by_text("No tokens yet",exact=True).wait_for()

            self._goto(page,base,agents,"Service tokens · "+SLUG)
            machine=page.locator('form[action$="/create"]')
            machine.get_by_label("Label (do not include secrets)").fill("Synthetic event agent")
            machine.locator('select[name="audience"]').select_option("forge-api")
            machine.locator('[name="scope_wake_consume"]').check()
            self._submit(page,'form[action$="/create"]',"Create token",agents+"/create",201)
            page.get_by_role("heading",name="Save your token · "+SLUG,exact=True).wait_for()
            self.assertEqual(page.locator("#service-token").count(),1)
            page.get_by_role("link",name="Back to tokens",exact=True).click()
            page.get_by_text("Synthetic event agent",exact=True).wait_for()
            self.assertEqual(page.locator("#service-token").count(),0)
            with service.store._connection(snapshot=True) as db:
                identity=db.execute("SELECT id FROM agent_credentials WHERE slug=?",(SLUG,)).fetchone()[0]

            self._goto(page,base,wake,"Event subscriptions")
            page.locator(".forge-account > summary").click()
            language=page.locator(".forge-account .language-picker")
            language.locator("select").select_option("en")
            self._submit(page,".forge-account .language-picker","Apply language","/locale",303)
            self.assertEqual(page.url,base+wake)
            form=page.locator("#wake-subscribe")
            form.locator('select[name="agent_id"]').select_option(identity)
            form.locator('select[name="audience"]').select_option("forge-api")
            form.locator('[name="kind"][value="discussion.topic.created"]').check()
            form.locator('[name="confirm"]').check()
            self._submit(page,"#wake-subscribe","Enable subscription",wake+"/subscribe",303)
            page.get_by_text("Subscription #1",exact=True).wait_for()
            page.get_by_text("Discussion topic created",exact=True).first.wait_for()
            self._goto(page,base,agents,"Service tokens · "+SLUG)
            self._submit(page,'form[action$="/rotate"]',"Rotate token",agents+"/rotate",200)
            self.assertEqual(page.locator("#service-token").count(),1)
            page.get_by_role("link",name="Back to tokens",exact=True).click()
            self.assertEqual(page.locator("#service-token").count(),0)
            self._submit(page,'form[action$="/revoke"]',"Revoke token",agents+"/revoke",303)
            page.get_by_text("No tokens yet.",exact=True).wait_for()

            self._goto(page,base,web,"Webhooks")
            selector = "main form.language-picker"
            page.locator(selector).locator("select").select_option("ru")
            self._submit(page,selector,"Apply language","/locale",303)
            page.get_by_role("heading",name="Вебхуки",exact=True).wait_for()
            self.assertEqual(page.url,base+web)
            page.locator(selector).locator("select").select_option("en")
            self._submit(page,selector,"Применить язык","/locale",303)
            page.get_by_role("heading",name="Webhooks",exact=True).wait_for()
            self.assertEqual(page.url,base+web)
            hook=page.locator('form[action="/webhooks/register"]')
            hook.locator('select[name="target"]').select_option("synthetic")
            hook.get_by_label("Events (comma-separated)").fill("discussion.topic.created")
            self._submit(page,'form[action="/webhooks/register"]',"Connect","/webhooks/register",200)
            page.get_by_text("Save this secret now. It will not be shown again.",exact=True).wait_for()
            self.assertEqual(page.locator("main form.language-picker").count(),0)
            self._goto(page,base,web,"Webhooks")
            self.assertEqual(page.get_by_text("Save this secret now. It will not be shown again.",exact=True).count(),0)
            page.get_by_role("link",name="History",exact=True).click()
            page.get_by_role("heading",name="Recent deliveries",exact=True).wait_for()
            self.assertEqual(page.locator("html").get_attribute("lang"),"en")
        finally:
            context.close()

    def _russian(self,browser,service):
        context=self._context(browser,service,360);base=service.origin
        try:
            page=context.new_page();page.set_default_timeout(5000)
            page.goto(base)
            page.get_by_label("Имя пользователя").fill("owner")
            page.get_by_label("Пароль").fill(PASSWORD)
            page.get_by_role("button",name="Войти",exact=True).click()
            page.get_by_role("heading",name="Репозитории",exact=True).wait_for()
            for path,heading in (("/settings","Доступ"),("/tokens","Токены Git"),
                  (f"/r/{SLUG}/settings","Настройки репозитория"),
                  (f"/r/{SLUG}/settings/agents","Сервисные токены · "+SLUG),
                  (f"/r/{SLUG}/settings/wake","Подписки на события"),(f"/r/{SLUG}/webhooks","Вебхуки")):
                self._goto(page,base,path,heading)
                self.assertEqual(page.locator("html").get_attribute("lang"),"ru")
        finally:
            context.close()


if __name__=="__main__":
    unittest.main()
