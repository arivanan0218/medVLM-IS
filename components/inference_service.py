"""
inference_service.py
====================
Singleton — thin facade over the MedVLM model.

Lazy-loads the model on the first call so startup is fast; subsequent
calls reuse the already-loaded instance from model/inference.py.
"""

import hashlib
import logging

log = logging.getLogger(__name__)


class InferenceService:
    """Singleton service wrapping the MedVLM inference pipeline."""

    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    # ── public interface ─────────────────────────────────────────────────

    def run(self, image_bytes: bytes) -> str:
        """
        Run MedVLM inference on *image_bytes* and return the report string.

        The underlying model singleton (model/inference.py) is loaded on
        first call and reused for all subsequent requests.
        """
        img_hash = hashlib.sha256(image_bytes).hexdigest()[:16]
        log.info("Inference: sha256=%s  size=%d bytes", img_hash, len(image_bytes))
        from model.inference import run_inference
        return run_inference(image_bytes)
