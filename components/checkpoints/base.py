"""
base.py
=======
Abstract base for all T1–T8 security checkpoint singletons.

Each concrete checkpoint:
  1. Declares  ``_instance = None``  as a class attribute.
  2. Implements ``checkpoint_id``, ``checkpoint_name``, and ``run()``.
  3. Returns a ``CheckpointResult`` from ``run()`` so downstream
     checkpoints can consume crypto outputs without coupling to app.py.
"""

from __future__ import annotations
from abc import ABC, abstractmethod
from dataclasses import dataclass, field


@dataclass
class CheckpointResult:
    """
    Carries the SSE proof payload AND any values downstream checkpoints need.

    Attributes
    ----------
    proof   : dict emitted to the browser (``data`` field of the SSE event).
    outputs : crypto values consumed by later checkpoints
              e.g. T6 → {aes_key, hmac_key} consumed by T1 and T2.
    """
    proof:   dict
    outputs: dict = field(default_factory=dict)


class SecurityCheckpoint(ABC):
    """Singleton base — each subclass shares exactly one instance."""

    _instance = None  # overridden per subclass by __new__

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    # ── interface ────────────────────────────────────────────────────────

    @property
    @abstractmethod
    def checkpoint_id(self) -> int:
        """Numeric ID shown in the UI pipeline (1–8)."""

    @property
    @abstractmethod
    def checkpoint_name(self) -> str:
        """Slug that becomes the ``name`` field of the SSE event."""

    @abstractmethod
    def run(self, enabled: bool, **kwargs) -> CheckpointResult:
        """
        Execute the checkpoint.

        Parameters
        ----------
        enabled : True  → apply real security operation.
                  False → apply the intentional vulnerability (demo mode).
        **kwargs: inputs required by this specific checkpoint.

        Returns
        -------
        CheckpointResult with proof dict and any output values.
        """

    # ── helpers ──────────────────────────────────────────────────────────

    def as_event(self, enabled: bool, proof: dict) -> dict:
        """Wrap *proof* in the SSE envelope the browser expects."""
        return {
            "type":    "checkpoint",
            "id":      self.checkpoint_id,
            "name":    self.checkpoint_name,
            "enabled": enabled,
            "data":    proof,
        }
