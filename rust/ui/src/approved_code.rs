// Exact static fragments from verified Final2/Login-R2 renderer.
#![allow(dead_code)]
pub(crate) const PART_BREADCRUMBS_0: &[&str] = &[
    "<span aria-current=\"page\">",
    "</span>",
];
pub(crate) const PART_BREADCRUMBS_1: &[&str] = &[
    "<a href=\"",
    "\">",
    "</a>",
];
pub(crate) const PART_BREADCRUMBS_2: &[&str] = &[
    "<li>",
    "</li>",
];
pub(crate) const PART_BREADCRUMBS_3: &[&str] = &[
    "<span aria-current=\"page\">",
    "</span>",
];
pub(crate) const PART_BREADCRUMBS_4: &[&str] = &[
    "<a href=\"",
    "\">",
    "</a>",
];
pub(crate) const PART_BREADCRUMBS_5: &[&str] = &[
    "<li>",
    "",
    "</li>",
];
pub(crate) const PART_BREADCRUMBS_6: &[&str] = &[
    "<nav class=\"breadcrumbs\" aria-label=\"",
    "\"><ol>",
];
pub(crate) const BRANCH_PICKER_0: &[&str] = &[
    "<li><a href=\"",
    "\"",
    ">",
    "<code translate=\"no\">",
    "</code></a></li>",
];
pub(crate) const BRANCH_PICKER_1: &[&str] = &[
    "<details class=\"branch-form branch-switcher\" id=\"branch\">\n      <summary class=\"btn branch-trigger\" aria-label=\"",
    "\">\n        ",
    "<code translate=\"no\">",
    "</code>",
    "\n      </summary>\n      <div class=\"menu-surface branch-options\">\n        <ul aria-label=\"",
    "\">",
    "</ul>\n      </div>\n    </details>",
];
pub(crate) const COMMITS_0: &[&str] = &[
    "<li><span class=\"timeline-node\">",
    "</span><div><span class=\"commit-subject\">",
    "</span><code title=\"",
    "\">",
    "</code></div></li>",
];
pub(crate) const TREE_0: &[&str] = &[
    "<code translate=\"no\">",
    "</code>",
];
pub(crate) const TREE_1: &[&str] = &[
    "<tr class=\"gh-file-record\"><th scope=\"row\"><a class=\"file-row\" href=\"",
    "\"><span class=\"file-row-name ",
    "\">",
    "<span class=\"file-name\" translate=\"no\">",
    "</span></span></a></th><td class=\"file-type\">",
    "</td></tr>",
];
pub(crate) const TREE_2: &[&str] = &[
    "<thead class=\"file-columns\"><tr><th scope=\"col\">",
    "</th><th scope=\"col\">",
    "</th></tr></thead>",
];
pub(crate) const TREE_3: &[&str] = &[
    "<table class=\"file-list gh-files\" aria-labelledby=\"files-title\">",
    "<tbody>",
    "</tbody></table>",
];
pub(crate) const NEW_BRANCH_0: &[&str] = &[
    "<option value=\"",
    "\"",
    ">",
    "</option>",
];
pub(crate) const NEW_BRANCH_1: &[&str] = &[
    "<details class=\"repo-disclosure branch-create\">\n      <summary>",
    "<span>",
    "</span>",
    "</summary>\n      <div class=\"branch-details\">\n        <p id=\"branch-name-hint\">",
    "</p>\n        <form class=\"branch-create-form\" method=\"post\" action=\"/branches\">\n          ",
    "<input type=\"hidden\" name=\"slug\" value=\"",
    "\">\n          <label>",
    "<input name=\"new\" required maxlength=\"192\"\n            pattern=\"(?!HEAD$)[A-Za-z0-9](?:[A-Za-z0-9_]|-){0,63}(?:/[A-Za-z0-9](?:[A-Za-z0-9_]|-){0,63}){0,7}\"\n            aria-describedby=\"branch-name-hint\"\n            autocapitalize=\"none\" spellcheck=\"false\"></label>\n          <label>",
    "<select name=\"source\" required>",
    "</select></label>\n          <button type=\"submit\" class=\"button button-primary\">",
    "</button>\n        </form>\n      </div>\n    </details>",
];
pub(crate) const README_TEXT_0: &[&str] = &[
    "<p class=\"panel-note\">",
    "</p>",
];
pub(crate) const README_TEXT_1: &[&str] = &["<article class=\"readme-markdown\" aria-label=\"", "\">", "</article>"];
pub(crate) const README_TEXT_2: &[&str] = &[
    "<p class=\"panel-note\">",
    "</p>",
];
pub(crate) const README_TEXT_3: &[&str] = &[
    "<p class=\"panel-note\">",
    "</p>",
];
pub(crate) const README_TEXT_4: &[&str] = &[
    "<pre class=\"source readme-source\" tabindex=\"0\" aria-label=\"",
    "\"><code>",
    "</code></pre>",
];
pub(crate) const LFS_CODE_HELP_0: &[&str] = &[
    "<div class=\"lfs-track\">\n          <p>",
    "</p>\n          <pre class=\"lfs-cli\" tabindex=\"0\"><code>git lfs track '*.step'\ngit add .gitattributes</code></pre>\n          <p>",
    " <code>.gitattributes</code> ",
    "</p>\n        </div>",
];
pub(crate) const LFS_CODE_HELP_1: &[&str] = &[
    "<details class=\"repo-disclosure lfs-help\" id=\"lfs-help\">\n      <summary>",
    "<span>Git LFS</span>",
    "</summary>\n      <div class=\"lfs-details\">\n        <p>",
    "</p>\n        <p>",
    "</p>\n        <pre class=\"lfs-cli\" tabindex=\"0\"><code>git lfs install</code></pre>\n        <p>",
    " <code>git lfs pull</code>.</p>\n        ",
    "\n      </div>\n    </details>",
];
pub(crate) const SOURCE_PREVIEW_0: &[&str] = &[
    "<pre class=\"source\" tabindex=\"0\" aria-label=\"",
    "\"><code>",
];
pub(crate) const SOURCE_PREVIEW_1: &[&str] = &[
    "<section class=\"lfs-pointer\" id=\"lfs-pointer\" aria-labelledby=\"lfs-pointer-title\">\n      <h3 id=\"lfs-pointer-title\">",
    "",
    "</h3>\n      <dl class=\"lfs-meta\">\n        <div><dt>",
    "</dt><dd id=\"lfs-pointer-size\">",
    " ",
    "</dd></div>\n        <div><dt>",
    "</dt><dd><code id=\"lfs-pointer-oid\">",
    "</code></dd></div>\n      </dl>\n      <p>",
    "</p>\n      <pre class=\"lfs-cli\" tabindex=\"0\"><code>git lfs pull</code></pre>\n      <p class=\"lfs-unchecked\">",
    "</p>\n    </section>\n    <p class=\"lfs-raw-label\">",
    "</p>",
    "",
];
pub(crate) const README_0: &[&str] = &[
    "<section class=\"panel readme-panel\" id=\"readme\" aria-labelledby=\"readme-title\">\n          <header class=\"panel-header\"><h2 id=\"readme-title\">README</h2></header>\n          <p class=\"panel-note\">",
    "</p>\n        </section>",
];
pub(crate) const README_1: &[&str] = &[
    "<p class=\"panel-note\">",
    "</p>",
];
pub(crate) const README_2: &[&str] = &[
    "<section class=\"panel readme-panel\" id=\"readme\" aria-labelledby=\"readme-title\">\n      <header class=\"panel-header\"><h2 id=\"readme-title\">",
    "<span translate=\"no\">",
    "</span></h2>\n        <a href=\"",
    "\" class=\"button button-neutral\">",
    "",
    "</a></header>\n      ",
    "\n    </section>",
];
pub(crate) const TAG_PANEL_0: &[&str] = &[
    "<li>",
    "<code>",
    "</code><code class=\"tag-oid\" title=\"",
    "\">",
    "</code></li>",
];
pub(crate) const TAG_PANEL_1: &[&str] = &[
    "<p class=\"panel-note\">",
    "</p>",
];
pub(crate) const TAG_PANEL_2: &[&str] = &[
    "<details class=\"repo-disclosure tag-help\">\n          <summary>",
    "",
    "",
    "</summary>\n          <p>",
    "</p>\n          <pre tabindex=\"0\"><code>git tag v1.0\ngit push origin refs/tags/v1.0</code></pre>\n          <p>",
    "</p>\n        </details>",
];
pub(crate) const TAG_PANEL_3: &[&str] = &[
    "<section class=\"panel tag-panel\" id=\"repo-tags\" aria-labelledby=\"repo-tags-title\">\n      <header class=\"panel-header\"><h2 id=\"repo-tags-title\">",
    "</h2><span class=\"count\">",
    "</span></header>\n      ",
    "",
    "\n    </section>",
];
pub(crate) const EMPTY_REPO_IMPORT_2: &[&str] = &[
    "<section class=\"panel git-import-help\" id=\"git-import-help\" aria-labelledby=\"git-import-title\">\n      <header class=\"panel-header\"><h2 id=\"git-import-title\">",
    "</h2></header>\n      <div class=\"git-import-body\">\n        <p>",
    "</p>\n        <pre class=\"git-import-commands\" tabindex=\"0\"><code>",
    "</code></pre>\n        <p>",
    " <code>main</code> ",
    " <code>origin</code>",
    " <code>rattle</code> ",
    "</p>\n        <p>",
    "</p>\n      </div>\n    </section>",
];
pub(crate) const SOURCE_ARCHIVE_HELP_0: &[&str] = &[
    "<div class=\"gh-zip-action\" id=\"source-archive\">\n          <a id=\"source-archive-link\" href=\"",
    "\" aria-describedby=\"source-archive-note\">",
    "",
    "</a>\n          <p id=\"source-archive-note\">",
    " <code>",
    "</code>",
    " ",
    "</p></div>",
];
pub(crate) const CODE_SEARCH_LINK_0: &[&str] = &[
    "<a class=\"btn code-search-link\" href=\"",
    "\">",
    "<span>",
    "</span></a>",
];
pub(crate) const REPO_0: &[&str] = &[
    "",
    " ",
];
pub(crate) const REPO_1: &[&str] = &[
    "<p class=\"lfs-clone-note\">",
    " <code>git lfs install</code> ",
    "</p>",
];
pub(crate) const REPO_2: &[&str] = &[
    "<a class=\"btn gh-flat-btn\" href=\"#repo-tags\">",
    "",
    "</a>",
];
pub(crate) const REPO_3: &[&str] = &[
    "<details class=\"repo-disclosure git-access gh-code-menu\" name=\"repo-code\">\n      <summary class=\"btn btn-primary\">",
    "<span>",
    "</span>",
    "</summary>\n      <div class=\"git-details\"><div class=\"gh-clone-heading\">",
    "<strong>",
    "</strong></div>\n        <div class=\"gh-https\">",
    "</div>\n        <label class=\"wb-clone-field\"><span class=\"sr-only\">",
    "</span>\n          <input type=\"text\" readonly value=\"",
    "\" aria-describedby=\"clone-hint\" spellcheck=\"false\" autocapitalize=\"none\">\n          <code id=\"clone-url\" class=\"sr-only\">",
    "</code></label>\n        <p id=\"clone-hint\">",
    "",
    " <a href=\"/tokens\">",
    "</a> ",
    "</p>\n        ",
    "",
    "",
    "",
    "\n      </div>\n    </details>",
];
pub(crate) const REPO_4: &[&str] = &[
    "<div class=\"gh-extra-actions\">",
    "</div>",
];
pub(crate) const REPO_5: &[&str] = &[
    "<div class=\"code-toolbar gh-code-tools\" role=\"group\" aria-label=\"",
    "\">\n      <div class=\"gh-refs-tools\">",
    "",
    "</div>\n      <div class=\"gh-code-primary\">",
    "",
    "</div>\n    </div>",
];
pub(crate) const REPO_6: &[&str] = &[
    "<section class=\"panel\" aria-labelledby=\"files-title\">\n          <header class=\"panel-header\"><h2 id=\"files-title\">",
    "</h2></header>\n          ",
    "\n        </section>",
    "",
    "",
];
pub(crate) const REPO_7: &[&str] = &[
    "<p class=\"panel-note\">",
    "</p>",
];
pub(crate) const REPO_8: &[&str] = &[
    "<a class=\"gh-history-link\" href=\"#commits-title\">",
    "<span>",
    "</span></a>",
];
pub(crate) const REPO_9: &[&str] = &[
    "<header class=\"panel-header wb-file-head\"><h2 id=\"files-title\" dir=\"auto\">",
    "</h2><span class=\"wb-file-kind\">",
    "</span>",
    "</header>",
];
pub(crate) const REPO_10: &[&str] = &[
    "<div class=\"revision-strip\">",
    "<h2 id=\"files-title\" class=\"sr-only\">",
    "</h2><span class=\"revision-subject\">",
    "</span><code class=\"short-oid\" title=\"",
    "\" translate=\"no\">",
    "</code>",
    "</div>",
];
pub(crate) const REPO_11: &[&str] = &[
    "<header class=\"panel-header\"><h2 id=\"files-title\">",
    "</h2></header>",
];
pub(crate) const REPO_12: &[&str] = &[
    "<a href=\"#readme\">",
    "README</a>",
];
pub(crate) const REPO_13: &[&str] = &[
    "<a href=\"",
    "\">",
    "<span translate=\"no\">",
    "</span></a>",
];
pub(crate) const REPO_14: &[&str] = &[
    "<aside class=\"gh-repo-resources\" aria-labelledby=\"gh-resources-title\"><h2 id=\"gh-resources-title\">",
    "</h2><ul>",
];
pub(crate) const REPO_15: &[&str] = &[
    "<li>",
    "</li>",
];
pub(crate) const REPO_16: &[&str] = &[
    "<section class=\"panel history gh-branch-history\" aria-labelledby=\"commits-title\">\n      <header class=\"panel-header\"><h2 id=\"commits-title\">",
    "</h2></header>\n      <p class=\"history-note\">",
    "</p>",
    "\n    </section>",
];
pub(crate) const REPO_17: &[&str] = &[
    "<div class=\"repo-workspace gh-code-layout",
    "\">\n      <div class=\"repo-file-column\">\n        ",
    "\n        <section class=\"panel Box files source-tree\" aria-labelledby=\"files-title\">",
    "",
    "</section>\n        ",
    "",
    "",
    "\n      </div>",
    "\n    </div>",
];
pub(crate) const REPO_BREADCRUMB_0: &[&str] = &[
    "<a href=\"/\">",
    "</a>",
];
pub(crate) const REPO_BREADCRUMB_1: &[&str] = &[
    "<span aria-current=\"page\">",
    "</span>",
];
pub(crate) const REPO_BREADCRUMB_2: &[&str] = &[
    "<a href=\"",
    "\">",
    "</a>",
];
pub(crate) const REPO_BREADCRUMB_3: &[&str] = &[
    "<span aria-current=\"page\">",
    "</span>",
];
pub(crate) const REPO_BREADCRUMB_4: &[&str] = &[
    "<a href=\"",
    "\">",
    "</a>",
];
pub(crate) const REPO_BREADCRUMB_5: &[&str] = &[
    "<span aria-current=\"page\">#",
    "</span>",
];
pub(crate) const REPO_BREADCRUMB_6: &[&str] = &[
    "<li>",
    "",
    "</li>",
];
pub(crate) const REPO_BREADCRUMB_7: &[&str] = &[
    "<nav class=\"repo-crumb\"",
    " aria-label=\"",
    "\"><ol>",
    "</ol></nav>",
];
pub(crate) const REPO_HEADER_0: &[&str] = &[
    "<span class=\"private-mark Label\">",
    "</span>",
];
pub(crate) const REPO_HEADER_1: &[&str] = &[
    "<p class=\"lede\">",
    "</p>",
];
pub(crate) const REPO_HEADER_2: &[&str] = &[
    "<div class=\"gh-repo-identity\">",
    "<h1 translate=\"no\">",
    "</h1>",
    "</div>",
];
pub(crate) const REPO_HEADER_3: &[&str] = &[
    "<div class=\"repo-heading-row\"><h1 dir=\"auto\">",
    "</h1>",
    "</div>",
    "",
];
pub(crate) const REPO_HEADER_4: &[&str] = &[
    "<header class=\"page-heading repo-page-heading ",
    "\">\n      ",
    "",
    "",
    "\n    </header>",
];
