// SPDX-License-Identifier: MIT
//! Metadata and query controls for an already authorized issue list.
use crate::{collab_view::Number, escape, list_search, workspace::bilingual, Locale};
use std::{collections::BTreeMap, fmt::Write};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filters {
    pub label: Option<Number>,
    pub assignee: String,
}

impl Filters {
    pub fn active(&self) -> bool {
        self.label.is_some() || !self.assignee.is_empty()
    }
}

#[derive(Debug)]
pub struct Label {
    pub id: Number,
    pub name: String,
    pub color: String,
}

#[derive(Debug, Default)]
pub struct Row {
    pub assignee: String,
    pub labels: Vec<Number>,
}

#[derive(Debug, Default)]
pub struct Listing {
    pub filters: Filters,
    pub labels: Vec<Label>,
    pub members: Vec<String>,
    pub rows: BTreeMap<Number, Row>,
}

fn option(value: &str, name: &str, selected: bool) -> String {
    let active = if selected { " selected" } else { "" };
    format!(
        r#"<option value="{}"{active}>{}</option>"#,
        escape(value),
        escape(name)
    )
}

impl Listing {
    pub(crate) fn controls(&self, l: Locale) -> String {
        let t = |a, b| bilingual(l, a, b);
        let mut labels = option(
            "",
            t("Все метки", "All labels"),
            self.filters.label.is_none(),
        );
        for label in &self.labels {
            labels.push_str(&option(
                &label.id.to_string(),
                &label.name,
                self.filters.label == Some(label.id),
            ));
        }
        let actor = &self.filters.assignee;
        let mut assignees = option("", t("Все исполнители", "All assignees"), actor.is_empty());
        assignees.push_str(&option(
            "@me",
            t("Назначено мне", "Assigned to me"),
            actor == "@me",
        ));
        assignees.push_str(&option(
            "@none",
            t("Без исполнителя", "Unassigned"),
            actor == "@none",
        ));
        if self.members.iter().all(|member| member != actor)
            && !actor.is_empty()
            && !actor.starts_with('@')
        {
            assignees.push_str(&option(actor, actor, true));
        }
        for member in &self.members {
            assignees.push_str(&option(member, member, member == actor));
        }
        format!(
            r#"<div class="record-project-filters">
            <select name="label" aria-label="{}">{labels}</select>
            <select name="assignee" aria-label="{}">{assignees}</select>
          </div>"#,
            t("Метка", "Label"),
            t("Исполнитель", "Assignee")
        )
    }

    pub(crate) fn badges(
        &self,
        l: Locale,
        base: &str,
        query: &str,
        sort: &str,
        issue: Number,
    ) -> String {
        let Some(row) = self.rows.get(&issue) else {
            return String::new();
        };
        if row.assignee.is_empty() && row.labels.is_empty() {
            return String::new();
        }
        let mut html = String::from(r#"<div class="issue-list-meta">"#);
        if !row.assignee.is_empty() {
            let filters = Filters {
                label: self.filters.label,
                assignee: row.assignee.clone(),
            };
            let target = list_search::project_url(base, query, sort, &filters);
            let caption = bilingual(l, "Исполнитель", "Assignee");
            let _ = write!(
                html,
                r#"<a class="issue-assignee" href="{target}" title="{caption}">{caption} · <bdi>{}</bdi></a>"#,
                escape(&row.assignee)
            );
        }
        for label in self
            .labels
            .iter()
            .filter(|label| row.labels.contains(&label.id))
        {
            let filters = Filters {
                label: Some(label.id),
                assignee: self.filters.assignee.clone(),
            };
            let target = list_search::project_url(base, query, sort, &filters);
            let color = match label.color.as_str() {
                color @ ("blue" | "green" | "red" | "violet" | "orange" | "gray" | "cyan") => color,
                _ => "gray",
            };
            let _ = write!(
                html,
                r#"<a class="ws-tag ws-{color}" href="{target}"><bdi>{}</bdi></a>"#,
                escape(&label.name)
            );
        }
        html.push_str("</div>");
        html
    }
}
