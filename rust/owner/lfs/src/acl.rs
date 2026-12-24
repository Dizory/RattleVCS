// SPDX-License-Identifier: MIT
//! Policy from the proven .29 private Git LFS lane. There is no child process.
pub const ACL: &[u8] = b"SELECT u.role,g.level FROM main.repositories r JOIN main.users u ON u.username=?1 LEFT JOIN main.repo_grants g ON g.slug=r.slug AND g.username=u.username WHERE r.slug=?2 LIMIT 2\0";
pub const PAT: &[u8] = b"SELECT digest,scope,created_at,expires_at FROM main.personal_tokens WHERE digest=?1 AND username=?2 AND slug=?3 LIMIT 2\0";

#[derive(Default)]
pub struct PolicyInput {
    pub role: Vec<u8>,
    pub write: bool,
    pub grant: Vec<u8>,
    pub scope: Vec<u8>,
    pub matched: bool,
    pub now: i64,
    pub created: i64,
    pub expires: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision { Allowed, BadCredential, Hidden, Forbidden }

pub fn decide(f: &PolicyInput) -> Option<Decision> {
    use Decision::*;
    let (role, grant, scope) = (f.role.as_slice(), f.grant.as_slice(), f.scope.as_slice());
    if f.now < 0 || !matches!(grant, b"" | b"viewer" | b"contributor")
        || !(matches!(role, b"owner" | b"writer" | b"reader") || (role.is_empty() && grant.is_empty())) {
        return None;
    }
    if scope.is_empty() {
        return (!f.matched && f.created == 0 && f.expires == 0).then_some(BadCredential);
    }
    if !matches!(scope, b"read" | b"write") { return None; }
    if !f.matched || f.created > f.now || f.expires <= f.now { return Some(BadCredential); }
    if role != b"owner" && grant.is_empty() { return Some(Hidden); }
    if f.write && !(scope == b"write" && (role == b"owner" || (role == b"writer" && grant == b"contributor"))) {
        return Some(Forbidden);
    }
    Some(Allowed)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn permission_boundaries() {
        use Decision::*;
        for (role, grant, scope, write, expected) in [
            ("owner", "", "write", true, Allowed),
            ("owner", "", "read", true, Forbidden),
            ("writer", "contributor", "write", true, Allowed),
            ("writer", "viewer", "write", true, Forbidden),
            ("reader", "contributor", "write", true, Forbidden),
            ("reader", "", "read", false, Hidden),
            ("reader", "viewer", "read", false, Allowed),
            ("", "", "read", false, Hidden),
        ] {
            let mut f = PolicyInput {
                role: role.as_bytes().to_vec(), grant: grant.as_bytes().to_vec(), scope: scope.as_bytes().to_vec(),
                write, matched: true, now: 20, created: 20, expires: 21,
            };
            assert_eq!(decide(&f), Some(expected));
            f.expires = f.now;
            assert_eq!(decide(&f), Some(BadCredential));
            f.expires = 21;
            f.created = 21;
            assert_eq!(decide(&f), Some(BadCredential));
            f.created = 20;
            f.matched = false;
            assert_eq!(decide(&f), Some(BadCredential));
        }
    }

    #[test]
    fn fails_closed_on_inconsistent_rows() {
        let mut f = PolicyInput::default();
        assert_eq!(decide(&f), Some(Decision::BadCredential));
        f.matched = true;
        assert_eq!(decide(&f), None);
        f.scope = b"admin".to_vec();
        assert_eq!(decide(&f), None);
        f.scope = b"read".to_vec();
        f.grant = b"viewer".to_vec();
        assert_eq!(decide(&f), None);
    }
}
