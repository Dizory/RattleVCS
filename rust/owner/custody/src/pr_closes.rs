// SPDX-License-Identifier: MIT
//! Close local issues once the native journal proves publication to main.
use super::{
    pr_sql::{
        self as sql,
        V::{N, T},
    },
    Db,
};

const MAX_ISSUES: usize = 16;

fn directives(body: &str) -> Vec<u32> {
    let mut numbers = Vec::new();
    let mut fence = None;
    for line in body.lines() {
        let content = line.trim_start_matches(' ');
        if line.len() - content.len() > 3 || content.starts_with('\t') {
            continue;
        }
        if let Some(marker @ (b'`' | b'~')) = content.bytes().next() {
            let run = content.bytes().take_while(|&b| b == marker).count();
            if run >= 3 {
                match fence {
                    None => fence = Some((marker, run)),
                    Some((start, width))
                        if start == marker && run >= width && content[run..].trim().is_empty() =>
                    {
                        fence = None;
                    }
                    _ => {}
                }
                continue;
            }
        }
        if fence.is_some() {
            continue;
        }
        let Some((keyword, tail)) = content.split_once(char::is_whitespace) else {
            continue;
        };
        if !keyword.eq_ignore_ascii_case("Closes") {
            continue;
        }
        let Some(value) = tail.trim().strip_prefix('#') else {
            continue;
        };
        let digits = value.strip_suffix('.').unwrap_or(value);
        if digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if let Some(number) = digits
            .parse::<u32>()
            .ok()
            .filter(|n| (1..=2147483647).contains(n))
        {
            if !numbers.contains(&number) {
                numbers.push(number);
                if numbers.len() == MAX_ISSUES {
                    break;
                }
            }
        }
    }
    numbers
}

pub(super) fn finalize(
    db: &Db,
    slug: &str,
    pr: u32,
    actor: &str,
    author: sql::Author<'_>,
    ts: i64,
) -> Option<()> {
    let body = sql::text(
        db,
        b"SELECT body FROM main.pull_requests WHERE slug=?1 AND number=?2",
        &[T(slug), N(pr.into())],
        4096,
    )?;
    for number in directives(&body) {
        sql::act(db,b"UPDATE main.issues SET status='closed',closed_by=?3,closed_at=?4,updated_at=max(updated_at,?4)
                     WHERE slug=?1 AND number=?2 AND status='open'",
                 &[T(slug),N(number.into()),T(actor),N(ts)])?;
        if sql::changes(db)? == 1 {
            // The durable closure is part of the merge. Event and wake quotas
            // still apply to notifications generated from that closure.
            if let Some(event) =
                sql::plan_event(db, slug, author, sql::Kind::IssueClosed, number, ts)?
            {
                event.write(db)?;
            }
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_distinct_local_directives_in_plain_lines() {
        let body = concat!(
            "Closes #1\ncloses #2.\n   Closes #1\n\n",
            "Mention Closes #3\nCloses other/repo#4\nCloses #05\nCloses #0\n",
            "```markdown\nCloses #6\n```\n",
            "~~~~ markdown\n~~~\nCloses #7\n~~~~\n",
            "    Closes #8\n> Closes #9\n`Closes #10`\n",
            "Closes #2147483648\nCloses #2147483647\n",
        );
        assert_eq!(directives(body), [1, 2, 2147483647]);
        let long = (1..=20)
            .map(|i| format!("Closes #{i}\n"))
            .collect::<String>();
        assert_eq!(directives(&long).len(), MAX_ISSUES);
    }
}
