"""Standalone trainer baking: freeze table -> single C binary."""

from cheatstudio.trainer.baker import bake_trainer, render_source, to_c_entries

__all__ = ["bake_trainer", "render_source", "to_c_entries"]
