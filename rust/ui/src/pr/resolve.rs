// SPDX-License-Identifier: MIT
//! Server-rendered editor for a conflict plan authorized by the caller.
use super::*;

pub enum Chunk<'a> {
    Common(&'a str),
    Conflict { source: &'a str, target: &'a str },
}

pub struct File<'a> {
    pub path: &'a str,
    pub chunks: &'a [Chunk<'a>],
}

#[derive(Clone, Copy, Default)]
pub struct Choice<'a> {
    pub mode: &'a str,
    pub text: &'a str,
}

#[derive(Clone, Copy)]
pub enum Problem {
    Block(usize),
    Size(usize),
    Other,
}

#[derive(Clone, Copy)]
pub enum Stage<'a> {
    Edit,
    Invalid(Problem),
    Preview {
        tree: Oid<'a>,
        results: &'a [String],
    },
    Stale,
}

pub struct Editor<'a> {
    pub revision: Option<u32>,
    pub source: Oid<'a>,
    pub target: Oid<'a>,
    pub ancestor: Oid<'a>,
    pub files: &'a [File<'a>],
    pub choices: &'a [Choice<'a>],
    pub stage: Stage<'a>,
}

const CHOICES: [(&str, &str); 4] = [
    ("source", "resolve.use_source"),
    ("target", "resolve.use_target"),
    ("both", "resolve.use_both"),
    ("manual", "resolve.manual"),
];

fn code_block(out: &mut String, l: Locale, class: &str, text: &str, empty_key: &str) {
    if text.is_empty() {
        let _ = write!(out, r#"<p class="resolve-empty">{}</p>"#, l.tr(empty_key));
    } else {
        let _ = write!(
            out,
            "<pre class=\"{class}\"><code>{}</code></pre>",
            escape(text)
        );
    }
}

fn conflict(
    out: &mut String,
    l: Locale,
    n: usize,
    pull: Pull<'_>,
    versions: (&str, &str),
    choice: Choice<'_>,
    stage: Stage<'_>,
) {
    let title = l.named("resolve.block", "{number}", &n.to_string());
    let stale = matches!(stage, Stage::Stale);
    let invalid = if matches!(stage, Stage::Invalid(Problem::Block(block)) if block == n) {
        r#" aria-invalid="true" aria-describedby="resolve-error""#
    } else {
        ""
    };
    let _ = write!(
        out,
        r#"<fieldset id="resolve-conflict-{n}" class="resolve-conflict"{invalid}><legend>{title}</legend>"#
    );
    if !stale {
        out.push_str(r#"<div class="resolve-choices">"#);
        for (mode, key) in CHOICES {
            let checked = if choice.mode == mode { " checked" } else { "" };
            let _ = write!(
                out,
                r#"<label><input type="radio" name="choice_{n}" value="{mode}" required{checked}>{}</label>"#,
                l.tr(key)
            );
        }
        out.push_str("</div>");
    }
    out.push_str(r#"<div class="resolve-sides">"#);
    for (side, key, branch, content) in [
        ("source", "code.source_branch", pull.source, versions.0),
        ("target", "pull.target_branch", pull.target, versions.1),
    ] {
        let _ = write!(
            out,
            r#"<section class="resolve-side" data-side="{side}" aria-labelledby="resolve-{side}-{n}"><h4 id="resolve-{side}-{n}">{} <code dir="auto">{}</code></h4>"#,
            l.tr(key),
            escape(branch)
        );
        code_block(out, l, "resolve-code", content, "resolve.no_lines");
        out.push_str("</section>");
    }
    out.push_str("</div>");
    if stale {
        if let Some((_, key)) = CHOICES.iter().find(|(mode, _)| *mode == choice.mode) {
            let _ = write!(out, r#"<p class="resolve-saved">{}</p>"#, l.tr(key));
        }
        if choice.mode == "manual" || !choice.text.is_empty() {
            let _ = write!(
                out,
                r#"<div class="resolve-saved"><h4>{}</h4>"#,
                l.tr("resolve.manual_text")
            );
            code_block(out, l, "resolve-code", choice.text, "resolve.no_lines");
            out.push_str("</div>");
        }
    } else {
        // HTML ignores one leading LF in a textarea; emit a separate LF before the payload.
        let _ = write!(
            out,
            "<div class=\"resolve-manual\"><label for=\"resolve-text-{n}\">{}</label>\
             <textarea id=\"resolve-text-{n}\" name=\"text_{n}\" aria-describedby=\"resolve-manual-tip\" rows=\"6\" spellcheck=\"false\" autocapitalize=\"off\">\n{}</textarea></div>",
            l.tr("resolve.manual_text"),
            escape(choice.text)
        );
    }
    out.push_str("</fieldset>");
}

fn file_navigation(l: Locale, files: &[File<'_>], editing: bool) -> String {
    let label = l.tr("resolve.files");
    let mut out = format!(
        r#"<nav class="resolve-files" aria-label="{label}"><h2>{label} <span>{}</span></h2><ul>"#,
        files.len()
    );
    for (i, file) in files.iter().enumerate() {
        let n = i + 1;
        let _ = write!(
            out,
            r##"<li><a href="#resolve-file-{n}"><code dir="auto">{}</code>"##,
            escape(file.path)
        );
        if editing {
            let _ = write!(
                out,
                r#"<span class="resolve-file-check">{}<span class="sr-only">{}</span></span>"#,
                icon("check"),
                l.tr("resolve.marked")
            );
        }
        out.push_str("</a></li>");
    }
    out.push_str("</ul>");
    if editing {
        let _ = write!(
            out,
            r#"<p class="resolve-progress"><span class="resolve-pending">{}</span><span class="resolve-complete">{}</span></p>"#,
            l.tr("resolve.pending"),
            l.tr("resolve.complete")
        );
    }
    out.push_str("</nav>");
    out
}

fn recovered_text(out: &mut String, l: Locale, choices: &[Choice<'_>]) {
    for (i, choice) in choices.iter().enumerate() {
        if choice.mode != "manual" && choice.text.is_empty() {
            continue;
        }
        let title = l.named("resolve.block", "{number}", &(i + 1).to_string());
        let _ = write!(out, r#"<section class="resolve-file"><h3>{title}</h3>"#);
        code_block(out, l, "resolve-result", choice.text, "resolve.no_lines");
        out.push_str("</section>");
    }
}

fn render_files(out: &mut String, l: Locale, pull: Pull<'_>, editor: &Editor<'_>) {
    let mut block = 0;
    for (i, file) in editor.files.iter().enumerate() {
        let n = i + 1;
        let _ = write!(
            out,
            r#"<section class="resolve-file" id="resolve-file-{n}" aria-labelledby="resolve-path-{n}"><h3 id="resolve-path-{n}"><code dir="auto">{}</code></h3>"#,
            escape(file.path)
        );
        if let Stage::Preview { results, .. } = editor.stage {
            code_block(out, l, "resolve-result", &results[i], "resolve.empty_file");
            if !results[i].is_empty() && !results[i].ends_with('\n') {
                let _ = write!(
                    out,
                    r#"<p class="resolve-no-newline">{}</p>"#,
                    l.tr("commit.newline")
                );
            }
        } else {
            for chunk in file.chunks {
                match *chunk {
                    Chunk::Common(text) if !text.is_empty() => {
                        code_block(out, l, "resolve-context", text, "resolve.no_lines");
                    }
                    Chunk::Common(_) => {}
                    Chunk::Conflict { source, target } => {
                        block += 1;
                        let choice = editor.choices.get(block - 1).copied().unwrap_or_default();
                        conflict(out, l, block, pull, (source, target), choice, editor.stage);
                    }
                }
            }
            if matches!(editor.stage, Stage::Edit | Stage::Invalid(_)) {
                let checked = if matches!(editor.stage, Stage::Edit) && !editor.choices.is_empty() {
                    " checked"
                } else {
                    ""
                };
                let _ = write!(
                    out,
                    r#"<div class="resolve-file-footer"><label><input type="checkbox" class="resolve-done" name="done_{n}" value="1" required{checked} aria-describedby="resolve-path-{n}"><span class="resolve-pending">{}</span><span class="resolve-complete">{}</span></label></div>"#,
                    l.tr("resolve.mark"),
                    l.tr("resolve.marked")
                );
            }
        }
        out.push_str("</section>");
    }
}

fn form_fields(
    out: &mut String,
    c: Chrome<'_>,
    r: RepoChrome<'_>,
    p: Pull<'_>,
    editor: &Editor<'_>,
) {
    out.push_str(&csrf(c.session.csrf));
    out.push_str(&revision_field(editor.revision));
    for (name, value) in [
        ("slug", r.slug.0),
        ("id", &p.id.to_string()),
        ("expected_source", editor.source.as_str()),
        ("expected_target", editor.target.as_str()),
        ("expected_ancestor", editor.ancestor.as_str()),
    ] {
        out.push_str(&hidden(name, value));
    }
    if let Stage::Preview { tree, .. } = editor.stage {
        out.push_str(&hidden("expected_tree", tree.as_str()));
        for (i, choice) in editor.choices.iter().enumerate() {
            let n = i + 1;
            let _ = write!(
                out,
                r#"<input type="hidden" name="choice_{n}" value="{}"><input type="hidden" name="text_{n}" value="{}">"#,
                escape(choice.mode),
                escape(choice.text)
            );
        }
        for i in 1..=editor.files.len() {
            let _ = write!(out, r#"<input type="hidden" name="done_{i}" value="1">"#);
        }
    }
}

pub fn render(
    c: Chrome<'_>,
    r: RepoChrome<'_>,
    p: Pull<'_>,
    mut editor: Editor<'_>,
) -> Result<String, Denial> {
    if !c.visible_repos.contains(&r.slug) {
        return Err(Denial::UnknownRepository);
    }
    let l = c.locale;
    let original = link(r.slug, p.id);
    let form = base(r.slug) + "/resolve";
    let back = l.tr("resolve.back");
    if matches!(editor.stage, Stage::Preview { results, .. } if results.len() != editor.files.len())
    {
        editor.stage = Stage::Invalid(Problem::Other);
    }
    let editing = matches!(editor.stage, Stage::Edit | Stage::Invalid(_));
    let stale = matches!(editor.stage, Stage::Stale);
    let pull = if stale {
        original
    } else {
        review_url(&original, editor.revision)
    };
    let version = editor.revision.map_or_else(String::new, |number| {
        format!(
            r#" <span class="pr-diff-version">{}</span>"#,
            tabs::revision_label(l, Some(number))
        )
    });
    let (stage, heading) = match editor.stage {
        Stage::Edit => ("edit", "resolve.title"),
        Stage::Invalid(_) => ("invalid", "resolve.title"),
        Stage::Preview { .. } => ("preview", "resolve.preview_title"),
        Stage::Stale => ("stale", "resolve.stale_title"),
    };
    let mut body = format!(
        r#"<section id="pr-resolve" data-stage="{stage}" aria-labelledby="resolve-title">
        <header class="resolve-heading">
          <a class="resolve-back" href="{pull}">{back}</a>
          <h1 id="resolve-title">{}</h1>
          <p class="resolve-pull"><span>#{}</span> {}{version}</p>
          <div class="resolve-direction">
            <span><span>{}</span> <code class="compare-name" dir="auto">{}</code></span>
            <span aria-hidden="true">←</span>
            <span><span>{}</span> <code class="compare-name" dir="auto">{}</code></span>
          </div>
        </header>"#,
        l.tr(heading),
        p.id,
        escape(p.title),
        l.tr("code.source_branch"),
        escape(p.source),
        l.tr("pull.target_branch"),
        escape(p.target),
    );
    if let Stage::Invalid(problem) = editor.stage {
        body.push_str(r#"<p class="resolve-warning" id="resolve-error" role="alert">"#);
        match problem {
            Problem::Block(n) => {
                let _ = write!(
                    body,
                    r##"<a href="#resolve-conflict-{n}">{}</a>. {}"##,
                    l.named("resolve.block", "{number}", &n.to_string()),
                    l.tr("resolve.invalid_block")
                );
            }
            Problem::Size(bytes) => {
                body.push_str(&l.named("resolve.invalid_size", "{bytes}", &bytes.to_string()))
            }
            Problem::Other => body.push_str(&l.tr("resolve.invalid")),
        }
        body.push_str("</p>");
    }
    if stale {
        let _ = write!(
            body,
            r#"<p class="resolve-warning" role="alert">{}</p>"#,
            l.tr("resolve.stale")
        );
    } else {
        let _ = write!(
            body,
            r#"<form id="pr-resolve-form" action="{form}" method="post">"#
        );
        form_fields(&mut body, c, r, p, &editor);
    }
    if editing {
        let _ = write!(
            body,
            r#"<p class="resolve-instructions" id="resolve-manual-tip">{}</p>"#,
            l.tr("resolve.hint")
        );
    } else if !stale {
        let _ = write!(
            body,
            r#"<p class="resolve-instructions" id="resolve-effect">{}</p>"#,
            l.tr("resolve.effect")
        );
    }

    let recover = stale && editor.files.is_empty();
    if !recover {
        body.push_str(r#"<div class="resolve-layout">"#);
        body.push_str(&file_navigation(l, editor.files, editing));
    }
    body.push_str(r#"<div class="resolve-workspace">"#);
    if recover {
        recovered_text(&mut body, l, editor.choices);
    } else {
        render_files(&mut body, l, p, &editor);
    }
    body.push_str(r#"<div class="resolve-actions">"#);
    if editing {
        let _ = write!(
            body,
            r#"<button type="submit" name="step" value="preview" class="btn btn-primary">{}</button>"#,
            l.tr("resolve.preview")
        );
    } else if stale {
        let _ = write!(body, r#"<a class="btn" href="{pull}">{back}</a>"#);
    } else {
        let mut branch: String = p.source.chars().take(40).collect();
        if branch.len() < p.source.len() {
            branch.push('…');
        }
        let _ = write!(
            body,
            r#"<button type="submit" name="step" value="edit" class="btn">{}</button>
               <button type="submit" name="step" value="commit" class="btn btn-primary" aria-describedby="resolve-effect">{}</button>"#,
            l.tr("resolve.edit"),
            l.named("resolve.commit", "{source}", &branch)
        );
    }
    body.push_str("</div></div>");
    if !recover {
        body.push_str("</div>");
    }
    if !stale {
        body.push_str("</form>");
    }
    body.push_str("</section>");
    let repo = RepoChrome {
        active: RepoTab::Pulls,
        detail: true,
        ..r
    };
    let return_to = if stale { pull } else { pull + "/conflicts" };
    Ok(document(
        l,
        l.text(heading),
        &shell_at(c, Active::Repos, Some(repo), &body, Some(&return_to)),
    ))
}
