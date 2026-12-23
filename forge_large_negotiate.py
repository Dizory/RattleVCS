"""Bounded Git protocol v0/v1 stateless upload-pack negotiation, no I/O.

The caller supplies decoded HTTP bytes and this repo's already advertised
capability tokens. Wants still require an advertised-ref check. Haves are
untrusted hints only; a separate repo/DAG guard must prove the exact common
commit before selecting a response ACK or omitting any objects.
"""
from dataclasses import dataclass

import smart_http

MAX_REQUEST_BYTES = smart_http.MAX_UPLOAD_REQUEST
MAX_PACKET_BYTES = 2048
MAX_WANTS = smart_http.MAX_WANTS
MAX_HAVES = smart_http.MAX_HAVES
ProtocolError = smart_http.ProtocolError
MULTI_ACK_DETAILED = b"multi_ack_detailed"
_IMPLEMENTED = frozenset((MULTI_ACK_DETAILED, b"symref=HEAD:refs/heads/main"))


@dataclass(frozen=True)
class Request:
    wants: tuple[str, ...]
    haves: tuple[str, ...]
    done: bool
    detailed: bool


def parse_control(data, allowed_caps):
    """Parse ordered unique wants/haves, done and the selected ACK mode.

    One wants section, a flush, then zero or more haves and a final flush or
    done. The previously accepted want+flush-only probe is non-final. This
    parser does not authorize or resolve a want or a have.
    """
    if not isinstance(data, (bytes, bytearray)) or not 1 <= len(data) <= MAX_REQUEST_BYTES:
        raise ProtocolError("Invalid upload-pack control size")

    # Never turn an accidental server advertisement into support for an
    # unimplemented wire mode. Large Git has canonically named HEAD/main.
    offered = _IMPLEMENTED.intersection(allowed_caps)
    wants, haves = [], []
    phase = "wants"
    done = detailed = False
    for line in smart_http.packets(bytes(data)):
        if phase == "end":
            raise ProtocolError("Unexpected trailing upload-pack packet")
        if line is None:
            if phase == "wants" and wants:
                phase = "haves"
            elif phase == "haves":
                phase = "end"
            else:
                raise ProtocolError("Unexpected upload-pack flush")
            continue
        if len(line) > MAX_PACKET_BYTES:
            raise ProtocolError("Upload-pack control packet too large")
        line = line.removesuffix(b"\n")
        if phase == "wants" and line.startswith(b"want "):
            if len(wants) >= MAX_WANTS:
                raise ProtocolError("Too many wants")
            _, raw, *caps = line.split(b" ")
            if caps and (wants or not all(caps) or len(caps) != len(set(caps)) or not set(caps) <= offered):
                raise ProtocolError("Unsupported upload-pack capability")
            # Only the first want may select capabilities. Advertised is not
            # enough: this client must explicitly request the detailed mode.
            if not wants:
                detailed = MULTI_ACK_DETAILED in caps
            wants.append(smart_http.oid(raw))
        elif phase == "haves" and line.startswith(b"have "):
            # Charge duplicates to the bounded wire budget as well.
            if len(haves) >= MAX_HAVES:
                raise ProtocolError("Too many haves")
            haves.append(smart_http.oid(line[5:]))
        elif phase == "haves" and line == b"done":
            done = True
            phase = "end"
        else:
            raise ProtocolError("Unexpected upload-pack control packet")
    if phase == "wants" or (phase == "haves" and haves):
        raise ProtocolError("Truncated upload-pack control")

    return Request(tuple(dict.fromkeys(wants)), tuple(dict.fromkeys(haves)), done, detailed)


def parse(data, allowed_caps):
    """Compatibility helper for callers that only inspect request framing."""
    request = parse_control(data, allowed_caps)
    return request.wants, request.haves, request.done


def prefix(common, *, done=True, detailed=False):
    """Encode the stateless round or final prefix for one graph-proven commit.

    Do not send an unqualified ACK in a non-final single-ACK round. Stock
    clients may then send a new POST containing done but no repeated common
    have, expecting a raw PACK. In detailed mode ACK common prompts replay;
    each round ends with NAK and we never offer ready/no-done/multi_ack.
    """
    if type(common) is not tuple or len(common) > 1:
        raise ProtocolError("Invalid proven common commit set")
    if type(done) is not bool or type(detailed) is not bool:
        raise ProtocolError("Invalid upload-pack response phase")
    nak = smart_http.pkt(b"NAK\n")
    if not common:
        return nak
    oid = common[0]
    if not isinstance(oid, str) or not oid.isascii():
        raise ProtocolError("Invalid proven common commit")
    raw = oid.encode("ascii")
    smart_http.oid(raw)
    if not done:
        return (smart_http.pkt(b"ACK " + raw + b" common\n") + nak) if detailed else nak
    return smart_http.pkt(b"ACK " + raw + b"\n")
