// SPDX-License-Identifier: MIT
//! OpenSSH forced command for the ordinary Git lane. The native owner is
//! the sole authority for repository grants, object checks and writes.
#![cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]

mod framing;
mod owner;
#[allow(dead_code)]
#[path = "../../../ssh_broker_wire.rs"] mod ssh_broker_wire;
#[allow(dead_code)]
#[path = "../../../ssh_keys.rs"] mod ssh_keys;

use std::collections::BTreeSet;
use std::env;
use std::ffi::OsString;
use std::io::{self, BufReader, Read, Write};
use std::net::SocketAddrV4;
use std::path::Path;
use std::time::Duration;

use owner::Owner;
use ssh_broker_wire::{self as broker, Command};

const MAX_UPLOAD: usize = 256 * 1024;
const FLUSH: &[u8] = b"0000";

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Git SSH request refused")
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Operation {
    Upload,
    Receive,
}

impl Operation {
    fn service(self) -> &'static str {
        match self {
            Self::Upload => "git-upload-pack",
            Self::Receive => "git-receive-pack",
        }
    }
}

fn parse_command(command: &str) -> io::Result<(Operation, &str)> {
    let (binary, argument) = command.split_once(' ').ok_or_else(invalid)?;
    let operation = match binary {
        "git-upload-pack" => Operation::Upload,
        "git-receive-pack" => Operation::Receive,
        _ => return Err(invalid()),
    };
    let route = argument.strip_prefix('\'').and_then(|s| s.strip_suffix('\''))
        .and_then(|s| s.strip_suffix(".git")).ok_or_else(invalid)?;
    let slug = route.strip_prefix('/').unwrap_or(route);
    if !broker::valid_slug(slug) {
        return Err(invalid());
    }
    Ok((operation, slug))
}

enum Gateway<'a> { Legacy(Owner), Registered(&'a str) }

impl Gateway<'_> {
    fn advertisement(&self, slug: &str, operation: Operation) -> io::Result<Vec<u8>> {
        match self {
            Self::Legacy(owner) => owner.advertisement(&format!("/git/{slug}.git"), operation),
            Self::Registered(id) => {
                let command = match operation { Operation::Upload => Command::AdvertiseUpload, Operation::Receive => Command::AdvertiseReceive };
                owner::strip_advertisement(&broker::git(command, id, slug, &[])?, operation)
            }
        }
    }

    fn rpc(&self, slug: &str, operation: Operation, data: &[u8]) -> io::Result<Vec<u8>> {
        match self {
            Self::Legacy(owner) => owner.rpc(&format!("/git/{slug}.git"), operation, data),
            Self::Registered(id) => {
                let command = match operation { Operation::Upload => Command::Upload, Operation::Receive => Command::Receive };
                broker::git(command, id, slug, data)
            }
        }
    }
}

fn forward_upload(owner: &Gateway<'_>, root: &str, in_stream: &mut BufReader<impl Read>, out: &mut impl Write) -> io::Result<()> {
    let mut wants = Vec::new();
    while let Some(packet) = framing::pkt(in_stream)? {
        if packet == FLUSH { break; }
        if !packet[4..].starts_with(b"want ") || wants.len() + packet.len() > 32 * 1024 {
            return Err(invalid());
        }
        wants.extend_from_slice(&packet);
    }
    if wants.is_empty() { return Ok(()); }
    wants.extend_from_slice(FLUSH);
    let mut haves = BTreeSet::new();
    let mut body = wants;
    while let Some(packet) = framing::pkt(in_stream)? {
        match packet.get(4..) {
            Some(b"done\n" | b"done") => {
                body.extend_from_slice(&packet);
                let result = owner.rpc(root, Operation::Upload, &body)?;
                out.write_all(&result)?;
                return out.flush();
            }
            Some(b"") => {
                let length = body.len();
                body.extend_from_slice(FLUSH);
                let answer = owner.rpc(root, Operation::Upload, &body)?;
                // A negotiation round has only ACK or NAK packets. The
                // final, potentially much larger pack follows `done`.
                if answer.len() > MAX_UPLOAD || !answer.ends_with(b"0008NAK\n") { return Err(invalid()); }
                out.write_all(&answer)?;
                out.flush()?;
                body.truncate(length);
            }
            Some(line) if line.starts_with(b"have ") && matches!(line.len(), 45 | 46) => {
                if haves.insert(packet.clone()) {
                    if haves.len() > 4096 || body.len() + packet.len() + 16 > MAX_UPLOAD {
                        return Err(invalid());
                    }
                    body.extend_from_slice(&packet);
                }
            }
            _ => return Err(invalid()),
        }
    }
    Err(invalid())
}

fn forward_receive(owner: &Gateway<'_>, root: &str, input: &mut BufReader<impl Read>, out: &mut impl Write) -> io::Result<()> {
    let Some(mut command) = framing::pkt(input)? else { return Ok(()); };
    if command == FLUSH { return Ok(()); }
    if framing::pkt(input)?.as_deref() != Some(FLUSH) { return Err(invalid()); }
    let deletion = command.get(45..85) == Some(&[b'0'; 40]);
    command.extend_from_slice(FLUSH);
    if deletion {
        if !input.buffer().is_empty() { return Err(invalid()); }
    } else {
        framing::pack(input, &mut command)?;
    }
    let result = owner.rpc(root, Operation::Receive, &command)?;
    out.write_all(&result)?;
    out.flush()
}

fn address_and_credential(arguments: &[OsString]) -> io::Result<(&str, &Path)> {
    let [first, second] = arguments else { return Err(invalid()); };
    if first != "-c" {
        return Ok((first.to_str().ok_or_else(invalid)?, Path::new(second)));
    }
    // In the companion, this binary is itself the account's login shell.
    // OpenSSH invokes it with -c and the key's configured command. Interpret
    // only this fixed command shape and never delegate to a shell.
    let mut fields = second.to_str().ok_or_else(invalid)?.split(' ');
    if fields.next() != Some("/usr/local/bin/rv-ssh-git") { return Err(invalid()); }
    let address = fields.next().filter(|s| !s.is_empty()).ok_or_else(invalid)?;
    let credential = fields.next().filter(|s| !s.is_empty()).ok_or_else(invalid)?;
    if fields.next().is_some() { return Err(invalid()); }
    Ok((address, Path::new(credential)))
}

fn registration(arguments: &[OsString]) -> Option<&str> {
    let [flag, command] = arguments else { return None; };
    if flag != "-c" { return None; }
    let id = command.to_str()?.strip_prefix("/usr/local/bin/rv-ssh-git --key ")?;
    ssh_keys::id(id).then_some(id)
}

fn authorized_key(kind: &OsString, encoded: &OsString) -> io::Result<()> {
    if kind != ssh_keys::KEY_TYPE { return Err(invalid()); }
    let encoded = encoded.to_str().ok_or_else(invalid)?;
    let text = format!("{kind} {encoded}", kind = ssh_keys::KEY_TYPE);
    if ssh_keys::parse(&text).filter(|key| key.encoded == encoded).is_none() { return Err(invalid()); }
    let id = broker::lookup(encoded)?;
    writeln!(io::stdout().lock(), "restrict,command=\"/usr/local/bin/rv-ssh-git --key {id}\" {text}")
}

fn run() -> io::Result<()> {
    let arguments = env::args_os().skip(1).collect::<Vec<_>>();
    if let [mode, kind, encoded] = arguments.as_slice() {
        if mode == "--authorized-key" { return authorized_key(kind, encoded); }
    }
    let original = env::var("SSH_ORIGINAL_COMMAND").map_err(|_| invalid())?;
    let (operation, slug) = parse_command(&original)?;
    let owner = if let Some(id) = registration(&arguments) {
        Gateway::Registered(id)
    } else {
        let (address, credential) = address_and_credential(&arguments)?;
        let address: SocketAddrV4 = address.parse().map_err(|_| invalid())?;
        if address.ip().octets() != [127, 0, 0, 1] || address.port() == 0 { return Err(invalid()); }
        Gateway::Legacy(Owner::open(address, credential)?)
    };
    // Bound a forced command even when an authenticated peer stops reading
    // or leaves the stdin pipe open mid-frame.
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(180));
        std::process::exit(1);
    });
    let mut out = io::stdout().lock();
    out.write_all(&owner.advertisement(slug, operation)?)?;
    out.flush()?;
    let mut input = BufReader::new(io::stdin().lock());
    match operation {
        Operation::Upload => forward_upload(&owner, slug, &mut input, &mut out),
        Operation::Receive => forward_receive(&owner, slug, &mut input, &mut out),
    }
}

fn main() {
    if run().is_err() {
        eprintln!("Git SSH request refused. Check the repository path and key grant.");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forced_command_only_accepts_a_single_ordinary_git_route() {
        assert_eq!(parse_command("git-upload-pack '/test-repo.git'").unwrap(), (Operation::Upload, "test-repo"));
        assert_eq!(parse_command("git-receive-pack 'test_repo.git'").unwrap(), (Operation::Receive, "test_repo"));
        for invalid in ["sh", "git-upload-pack --help", "git-upload-pack '../../test.git'", "git-upload-pack 'test.git' x", "git-upload-pack '/test.git'; id"] {
            assert!(parse_command(invalid).is_err());
        }
    }

    #[test]
    fn login_shell_selects_only_the_fixed_bridge() {
        let arguments = |s: &str| [OsString::from("-c"), OsString::from(s)];
        let valid = arguments("/usr/local/bin/rv-ssh-git 127.0.0.1:18080 /run/ssh/grant");
        assert_eq!(address_and_credential(&valid).unwrap(), ("127.0.0.1:18080", Path::new("/run/ssh/grant")));
        for invalid in ["/bin/sh", "/usr/local/bin/rv-ssh-git a b ; id", "/usr/local/bin/rv-ssh-git a"] {
            assert!(address_and_credential(&arguments(invalid)).is_err());
        }
        let id = "a".repeat(64);
        let registered = arguments(&format!("/usr/local/bin/rv-ssh-git --key {id}"));
        assert_eq!(registration(&registered), Some(id.as_str()));
        let trailing = arguments(&format!("/usr/local/bin/rv-ssh-git --key {id} ; id"));
        assert!(registration(&trailing).is_none());
        assert!(registration(&[OsString::from("--key"), OsString::from(id)]).is_none());
    }
}
