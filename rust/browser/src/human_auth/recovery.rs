// SPDX-License-Identifier: MIT
//! Operator-issued, single-use sign-in for schema 6. The online endpoints
//! never issue an initial code. Each successful step replaces the previous
//! verifier under BEGIN IMMEDIATE. Neither step creates a browser session.
use super::*;
use LoginError::{Bad, Busy, Storage};

const CODE: &[u8] = b"\0RattleVCS Forge one-time password v1\0";
const SETUP: &[u8] = b"\0RattleVCS Forge password setup v1\0";
const CODE_SECONDS: i64 = 86_400;
const SETUP_SECONDS: i64 = 900;
const UPDATE: &[u8] = b"UPDATE main.users SET salt=?1,password_digest=?2,session_revision=session_revision+1 WHERE username=?3 AND session_revision=?4 AND session_revision<9223372036854775807\0";

fn timestamp(raw: &[u8]) -> Option<i64> {
    (raw.len() == 10 && raw.iter().all(u8::is_ascii_digit)).then_some(())?;
    str::from_utf8(raw).ok()?.parse().ok()
}

pub(super) fn code_expiry(pass: &[u8]) -> Option<i64> {
    let v = pass.strip_prefix(b"rv1_")?;
    if v.len() != 35 || v[10] != b'_' || !v[11..].iter().copied().all(alnum) {
        return None;
    }
    timestamp(&v[..10])
}

fn valid_until(expiry: i64, current: i64, ttl: i64) -> bool {
    expiry > current && expiry <= current.saturating_add(ttl)
}

// Ordinary passwords reject control bytes, including NUL. Keep the existing
// PBKDF2 parameters and random salt, but make the two temporary credentials
// unusable as passwords, even if an old browser service reads the database.
// The expiry is part of the authenticated value, never a client-side timeout.
fn verifier(
    purpose: &[u8],
    name: &str,
    revision: i64,
    raw: &[u8],
    salt: &[u8; 16],
) -> Option<Bytes<32>> {
    let mut input = Secret(Vec::with_capacity(256));
    for part in [
        purpose,
        name.as_bytes(),
        b"\0",
        revision.to_string().as_bytes(),
        b"\0",
        raw,
    ] {
        input.0.extend_from_slice(part);
    }
    kdf(&input.0, salt)
}

fn replace(
    f: &volume::Fence,
    name: &str,
    before: &Credentials,
    record: (Bytes<16>, Bytes<32>),
    expiry: i64,
    ttl: i64,
) -> Result<(), LoginError> {
    let db = checked_write(f, name, before)?;
    if !valid_until(expiry, now().ok_or(Storage)?, ttl) {
        return Err(Bad);
    }
    let (salt, key) = record;
    db.exec(UPDATE, &[B(&salt.0), B(&key.0), T(name), N(before.rev)])
        .ok_or(Storage)?;
    if unsafe { sqlite3_changes(db.0) } != 1 {
        return Err(Storage);
    }
    db.exec(b"DELETE FROM main.sessions WHERE username=?1\0", &[T(name)])
        .ok_or(Storage)?;
    db.exec(
        b"DELETE FROM main.personal_tokens WHERE username=?1\0",
        &[T(name)],
    )
    .ok_or(Storage)?;
    check_pages(&db).ok_or(Storage)?;
    finish(f, db).ok_or(Storage)
}

pub(super) fn exchange(
    f: &volume::Fence,
    name: &str,
    code: &[u8],
    expiry: i64,
    before: Option<&Credentials>,
) -> Result<Header, LoginError> {
    let time = now().ok_or(Storage)?;
    if !valid_until(expiry, time, CODE_SECONDS) {
        return Err(Bad);
    }
    let (salt, rev) = before.map_or((&[0u8; 16], 0), |c| (&c.salt.0, c.rev));
    let tested = verifier(CODE, name, rev, code, salt).ok_or(Storage)?;
    let before = before.filter(|c| equal(&tested.0, &c.key.0)).ok_or(Bad)?;
    let ticket = new_ticket().ok_or(Storage)?;
    let until = time.checked_add(SETUP_SECONDS).ok_or(Storage)?;
    let mut value = Secret(Vec::with_capacity(96));
    value
        .0
        .extend_from_slice(format!("{name}~{until}~").as_bytes());
    value.0.extend_from_slice(ticket.text().as_bytes());
    let salt = random_salt().ok_or(Storage)?;
    let key = verifier(
        SETUP,
        name,
        rev.checked_add(1).ok_or(Storage)?,
        &value.0,
        &salt.0,
    )
    .ok_or(Storage)?;
    replace(f, name, before, (salt, key), expiry, CODE_SECONDS)?;
    Ok(Header::BeginReset(value))
}

struct Grant<'a> {
    name: &'a str,
    expiry: i64,
    raw: &'a [u8],
}

fn grant<'a>(cookies: &[&'a str], time: i64) -> Option<Grant<'a>> {
    let mut value = None;
    for field in cookies.iter().flat_map(|row| row.split(';')) {
        let (key, val) = field
            .trim_matches(' ')
            .split_once('=')
            .unwrap_or((field.trim_matches(' '), ""));
        if key.trim_matches(' ') == "__Host-rvreset"
            && (key != "__Host-rvreset" || value.replace(val).is_some())
        {
            return None;
        }
    }
    let raw = value?;
    let (name, rest) = raw.split_once('~')?;
    let (stamp, secret) = rest.split_once('~')?;
    let expiry = timestamp(stamp.as_bytes())?;
    if !user(name) || !token(secret) || !valid_until(expiry, time, SETUP_SECONDS) {
        return None;
    }
    Some(Grant {
        name,
        expiry,
        raw: raw.as_bytes(),
    })
}

struct Form {
    username: String,
    proof: String,
    password: Secret,
    repeat: Secret,
}

fn form(raw: &[u8]) -> Option<Form> {
    let (mut username, mut proof, mut password, mut repeat) = (None, None, None, None);
    for pair in raw.split(|b| *b == b'&') {
        let at = pair.iter().position(|b| *b == b'=')?;
        let value = &pair[at + 1..];
        let secret = || Some(Secret(browser_issue::unquote(value, 512)?.into_bytes()));
        match &pair[..at] {
            b"username" if username.is_none() => {
                username = Some(browser_issue::unquote(value, 32)?)
            }
            b"csrf" if proof.is_none() => proof = Some(browser_issue::unquote(value, 64)?),
            b"password" if password.is_none() => password = Some(secret()?),
            b"repeat_password" if repeat.is_none() => repeat = Some(secret()?),
            _ => return None,
        }
    }
    Some(Form {
        username: username?,
        proof: proof?,
        password: password?,
        repeat: repeat?,
    })
}

fn complete(
    f: &volume::Fence,
    brake: &mut Brake,
    grant: &Grant<'_>,
    form: &Form,
) -> Result<Option<rv_ui::ResetError>, LoginError> {
    if !brake.permitted(grant.name) {
        return Err(Busy);
    }
    let before = snapshot(f, grant.name).ok_or(Storage)?;
    let (salt, rev) = before
        .as_ref()
        .map_or((&[0u8; 16], 0), |c| (&c.salt.0, c.rev));
    let key = verifier(SETUP, grant.name, rev, grant.raw, salt).ok_or(Storage)?;
    let Some(before) = before.filter(|c| equal(&key.0, &c.key.0)) else {
        brake.failed(grant.name);
        return Err(Bad);
    };
    if !valid_account_password(&form.password.0) {
        return Ok(Some(rv_ui::ResetError::Policy));
    }
    if form.password.0 != form.repeat.0 {
        return Ok(Some(rv_ui::ResetError::Mismatch));
    }
    let record = password_record(&form.password.0).ok_or(Storage)?;
    replace(f, grant.name, &before, record, grant.expiry, SETUP_SECONDS)?;
    Ok(None)
}

pub(super) fn route(
    f: &volume::Fence,
    brake: &mut Brake,
    head: &mut Option<Header>,
    cookies: &[&str],
    raw: Option<Secret>,
    l: browser_discussion::Words,
) -> Reply {
    let Some(time) = now() else {
        return unavailable();
    };
    let Some(g) = grant(cookies, time) else {
        return if raw.is_none() {
            answer(303, "/login")
        } else {
            expired(l)
        };
    };
    let locale = if l.ru {
        rv_ui::Locale::Ru
    } else {
        rv_ui::Locale::En
    };
    // A GET displays no account data. POST verifies both a per-cookie form
    // proof and the persisted verifier, in addition to the origin checks.
    let Some(digest) = sha(g.raw) else {
        return unavailable();
    };
    let proof: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let page = |err| (200, rv_ui::password_reset(locale, g.name, &proof, err));
    let Some(raw) = raw else { return page(None) };
    let Some(post) = form(&raw.0) else {
        return bad_head();
    };
    drop(raw);
    let Ok(sent): Result<&[u8; 64], _> = post.proof.as_bytes().try_into() else {
        return untrusted();
    };
    if post.username != g.name || !equal(sent, proof.as_bytes().try_into().unwrap()) {
        return untrusted();
    }
    match complete(f, brake, &g, &post) {
        Ok(None) => {
            *head = Some(Header::EndReset);
            answer(303, "/login")
        }
        Ok(Some(err)) => page(Some(err)),
        Err(Bad) => expired(l),
        Err(Busy) => throttled(l),
        Err(Storage) => unavailable(),
    }
}

fn expired(l: browser_discussion::Words) -> Reply {
    let locale = if l.ru {
        rv_ui::Locale::Ru
    } else {
        rv_ui::Locale::En
    };
    (
        401,
        rv_ui::login(
            locale,
            Some(rv_ui::Notice {
                text: l.t(
                    "Время для смены пароля истекло или пароль уже изменён. Войдите заново.",
                    "Password setup expired or the password has already changed. Sign in again.",
                ),
                russian_fallback: false,
            }),
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_time_password_format_is_reserved_and_time_limited() {
        let code = b"rv1_1900000000_0123456789abcdefghijk-_l";
        assert_eq!(code_expiry(code), Some(1_900_000_000));
        assert!(!valid_account_password(code));
        assert!(valid_account_password(b"ordinary password"));
        assert_eq!(code_expiry(&code[1..]), None);
        assert_eq!(
            code_expiry(b"rv1_190000000X_0123456789abcdefghijk-_l"),
            None
        );
        assert_eq!(
            code_expiry(b"rv1_1900000000_0123456789abcdefghijk!!l"),
            None
        );
        assert!(valid_until(1_900_000_000, 1_899_999_999, CODE_SECONDS));
        assert!(!valid_until(1_900_000_000, 1_900_000_000, CODE_SECONDS));
        assert!(!valid_until(1_900_000_000, 1_899_900_000, CODE_SECONDS));
    }

    #[test]
    fn only_a_single_unexpired_setup_cookie_is_accepted() {
        let value = "__Host-rvreset=owner~1900000000~aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let time = 1_899_999_900;
        assert_eq!(
            grant(&["__Host-rvlocale=ru", value], time).unwrap().name,
            "owner"
        );
        assert!(grant(&[value], 1_900_000_000).is_none());
        assert!(grant(&[value], 1_899_990_000).is_none());
        assert!(grant(&[value, value], time).is_none());
        assert!(grant(&[value, "__Host-rvreset"], time).is_none());
        assert!(grant(&[&value.replace("owner", "ow%0Aner")], time).is_none());
        assert!(grant(&[&value.replace("~", ".")], time).is_none());
        assert!(grant(&[&value.replace('=', " =")], time).is_none());
        assert!(matches!(cookie(&[value]), Some(None)));
    }

    #[test]
    fn setup_form_is_distinct_from_an_ordinary_sign_in() {
        let fields =
            "username=owner&password=example+phrase&repeat_password=example+phrase&csrf=abc";
        let decoded = form(fields.as_bytes()).unwrap();
        assert_eq!(decoded.password.0, b"example phrase");
        assert_eq!(decoded.repeat.0, decoded.password.0);
        assert!(decode(fields.as_bytes(), true).is_none());
        assert!(form(b"username=owner&password=example+phrase").is_none());
        for extra in [
            "&username=other",
            "&csrf=abc",
            "&repeat_password=",
            "&new=value",
        ] {
            assert!(form(format!("{fields}{extra}").as_bytes()).is_none());
        }
    }
}
