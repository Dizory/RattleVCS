"""Large Git fast-forward PR publication, using the existing loose ref protocol.

Call only under Forge's scoped repo guard. The PR store provides the optional
durable witness and live authorization context. No new Git object is written.
"""
from contextlib import closing
import os
import time

import forge_compare as cmp
import forge_git as git
import forge_large_graph as graph
import forge_large_mode as mode
import forge_large_multi as multi
import forge_large_objects as objects
import forge_refs as refs
import receive_pack as legacy


def ref_witness(root, slug, branch, *, sync=False):
    """Return exact current loose (oid,device,inode), or None if absent.

    Recognizes both Large configurations; normal repositories delegate to the
    old adapter. An unreadable or unsyncable witness is not proof of absence.
    """
    if not refs.good_branch(branch):
        raise ValueError("Invalid Large Git PR branch")
    repo = git.repo_path(root, slug)
    if not mode.mode(repo):
        return cmp.ref_witness(root, slug, branch, sync=sync)

    deadline = graph._until(time.monotonic() + graph.MAX_SECONDS)
    with graph._repo(repo, multiref=True) as state:
        heads, _, _ = multi._snapshot(state, deadline)
        if branch not in heads:
            return None
        with multi._parent(state, branch, create=False) as (parent, leaf):
            first, initial = refs._read_at(parent, leaf, state.mount)
            if first.decode("ascii") != heads[branch]:
                raise graph.GraphError("Large Git PR ref changed during verification")
            if sync:
                # Reconciliation never confirms a rename whose own containing
                # directory could not be synced successfully.
                os.fsync(parent)
            multi._present(state, branch, parent)
            graph._verify_limits(state)
            second, final = refs._read_at(parent, leaf, state.mount)
            if first != second or refs.identity(initial) != refs.identity(final):
                raise graph.GraphError("Large Git PR ref changed during verification")
            graph._check_time(deadline)
            return first.decode("ascii"), *refs.identity(initial)


def merge_ff(root, slug, source, target, expected_source, expected_target, *,
             before_publish=None, publication_guard=None):
    """Move an existing target to an existing source, only if pinned and FF.

    The caller continues to hold the repo guard through both callbacks. The
    source closure is not rebuilt into objects: the full verified union (and
    its ordinary fetch PACK) is checked before any target ref lock is staged.
    """
    if not refs.good_branch(source) or not refs.good_branch(target) or source == target:
        raise ValueError("Invalid Large Git PR branch selection")
    graph._oid(expected_source)
    graph._oid(expected_target)
    if (before_publish is not None and not callable(before_publish)
            or publication_guard is not None and not callable(publication_guard)):
        raise ValueError("Invalid Large Git PR publication hooks")

    deadline = graph._until(time.monotonic() + graph.MAX_SECONDS)
    try:
        repo = git.repo_path(root, slug)
        with graph._repo(repo, multiref=True) as state:
            initial, _, _ = multi._snapshot(state, deadline)
            if (initial.get(source), initial.get(target)) != (expected_source, expected_target):
                raise cmp.Conflict("Branches changed; compare again")
            if expected_source == expected_target:
                raise cmp.Conflict("Branches are already equal")

            disk, _, _ = graph._inventory(state, deadline)
            checked = multi._walk_union(initial.values(), disk.get, deadline, limits=state.limits)
            if not graph._contains_ancestor(checked, expected_source, expected_target, deadline):
                raise cmp.Conflict("Target cannot fast-forward")

            # Source remains advertised and old target is its ancestor. Moving
            # target introduces no root or object into the union. Exercise the
            # bounded exporter on this unchanged union before making a receipt.
            pack, size = graph._pack(checked, deadline, state=state)
            with closing(pack):
                if not 32 <= size <= state.limits.pack_bytes:
                    raise cmp.Conflict("Large Git merge export exceeds its budget")

            multi._publish(state, target, expected_source, initial, deadline, lambda: True,
                           before_publish=before_publish, publication_guard=publication_guard)
            return expected_source
    except graph.PublicationUncertain:
        raise cmp.PublicationUncertain("Large Git ref advanced; final publication not verified") from None
    except (PermissionError, FileNotFoundError):
        raise
    except (graph.GraphError, legacy.ReceiveError, legacy.Refused, objects.ObjectError, OSError):
        raise cmp.Conflict("Large Git fast-forward validation refused") from None
