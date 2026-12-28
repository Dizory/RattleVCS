"""Private, read-only rendering for repository Markdown forms."""
from forge_auth import good_slug
from forge_pr import MAX_BODY_BYTES, MAX_COMMENT_BYTES, MAX_TITLE_BYTES, _text

# Match the form's action exactly. No preview operation delegates to the
# corresponding mutation, resolves mentions, or persists a draft.
ACTIONS = frozenset({
    "/preview/issues/create", "/preview/issues/comment", "/preview/issues/edit",
    "/preview/pulls/create", "/preview/pulls/comment",
    "/preview/discussions/create", "/preview/discussions/reply",
})


def post(handler, path, data, session, token):
    from forge_discussion_routes import available
    from forge_git import repo_path
    from forge_large_mode import mode
    from forge_pull_routes import large_available

    service = handler.server
    slug = data.get("slug", "")
    if path not in ACTIONS or not good_slug(slug):
        raise FileNotFoundError()
    _, _, section, operation = path.split("/")
    create = operation in ("create", "edit")
    if section == "discussions" and not available(service):
        raise FileNotFoundError()
    with service.transaction(slug, session[0], session_token=token):
        permission = service.store.access(session[0], slug)
        if create and permission not in ("owner", "contributor"):
            raise PermissionError()
        repo = repo_path(service.root, slug)
        large = mode(repo)
        large_pr = large and large_available(service, repo)
        if section == "pulls" and large and not large_pr:
            raise FileNotFoundError()

        # The input may be incomplete while composing. Apply the same text and
        # byte limits as the actual form. Nothing is looked up by typed IDs.
        field = "description" if create and section != "discussions" else "body"
        body = _text(data.get(field, ""), field, MAX_BODY_BYTES if create else MAX_COMMENT_BYTES,
                     multiline=True, required=False)
        title = (_text(data.get("title", ""), "title", MAX_TITLE_BYTES, multiline=False, required=False)
                 if create else "")
    return handler.page("markdown_preview", session, slug=slug, permission=permission,
                        large_mode_enabled=large, large_pr_enabled=large_pr, draft_section=section,
                        draft_body=body, draft_title=title)
