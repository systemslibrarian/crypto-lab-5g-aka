"""Public constructor."""

from labkit.game import LinkGame


def create_game(exercise="rel15", random_bytes=None):
    """Create one fresh game: is the phone in the cell the target?"""
    return LinkGame(exercise) if random_bytes is None else LinkGame(exercise, random_bytes)


__all__ = ["create_game"]
