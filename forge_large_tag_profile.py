"""One-way immutable-tag profile opt-in for already registered Large Git.

The marker changes no Git-format extension. Standard Git reads all four exact
Large Git profiles. Older Forge deliberately refuses the tag-bearing configs.
Only the caller-authenticated owner guard may publish an activation.
"""
import forge_history_profile as history

CLASSIC_TAG_CONFIG = (history.EXTENDED_CONFIG.split(b"[rattlevcs]\n", 1)[0]
                      + b"[rattlevcs]\n\timmutabletags = 1\n")
EXTENDED_TAG_CONFIG = history.EXTENDED_CONFIG + b"\timmutabletags = 1\n"


class TagProfileError(history.ProfileError):
    """The tag profile could not be recognized or activated safely."""


class PublicationUncertain(history.PublicationUncertain, TagProfileError):
    """The tag profile is visible but the final durable commit is uncertain."""


def _describe(config):
    """Exact (extended, tags) pair, None for ordinary, error for unknown."""
    from forge_large_mode import NORMAL_CONFIG, STREAM_CONFIG

    if config == NORMAL_CONFIG:
        return None
    if config == STREAM_CONFIG:
        return False, False
    if config == history.EXTENDED_CONFIG:
        return True, False
    if config == CLASSIC_TAG_CONFIG:
        return False, True
    if config == EXTENDED_TAG_CONFIG:
        return True, True
    raise history.ProfileError("Unrecognized Large Git configuration")


def tags_enabled(repo):
    """None for ordinary Git; False/True for known Large Git tag profiles."""
    try:
        pair = history._flags(repo)
    except history.ProfileError as exc:
        raise TagProfileError(str(exc)) from None
    return None if pair is None else pair[1]


def enable(repo, *, publication_guard=None):
    """Enable tags without changing refs, objects or history profile."""
    try:
        return history._enable(repo, add_tags=True, publication_guard=publication_guard)
    except history.PublicationUncertain as exc:
        raise PublicationUncertain(str(exc)) from None
    except history.ProfileError as exc:
        raise TagProfileError(str(exc)) from None
