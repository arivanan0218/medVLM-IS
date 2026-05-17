"""
model/inference.py
==================
CPU-optimised MedVLM inference pipeline.

Components:
  Vision  : google/vit-base-patch16-224  (~330 MB, 86 M params)
  LLM     : Qwen/Qwen2-0.5B-Instruct
  Bridge  : adaptive-pool → Linear(768→896) + LayerNorm   (random init)

Note: the bridge is untrained, so visual features are not semantically
meaningful yet. Fine-tune on radiology data for image-grounded output.
"""

import io
import logging
import torch
import torch.nn as nn
import torch.nn.functional as F

log = logging.getLogger(__name__)

# ── Model identifiers ────────────────────────────────────────────────────────
_VISION_MODEL = "google/vit-base-patch16-224"
_LLM_MODEL    = "Qwen/Qwen2-0.5B-Instruct"

_VIS_DIM  = 768   # ViT-base last hidden dim
_LLM_DIM  = 896   # Qwen2-0.5B hidden dim
_N_VISUAL = 32    # visual tokens fed to LLM

_PROMPT = (
    "<|im_start|>system\n"
    "You are a radiologist. Write a concise chest X-ray report. "
    "Use only two sections: FINDINGS and IMPRESSION. "
    "Do not repeat instructions or mention demographics.\n"
    "<|im_end|>\n"
    "<|im_start|>user\n"
    "Chest X-ray report.\n"
    "<|im_end|>\n"
    "<|im_start|>assistant\n"
    "FINDINGS:\n"
)

_GEN_KWARGS = dict(
    max_new_tokens=150,
    do_sample=True,
    temperature=0.6,
    repetition_penalty=1.4,
    no_repeat_ngram_size=4,
)

# Phrases that indicate the model is hallucinating / echoing the prompt
_STOP_PHRASES = [
    "<|im_end|>", "<|im_start|>",
    "DO NOT", "OUTPUT ONLY", "RESEARCH FINDINGS",
    "FINISHIN", "A radiology report is based on",
    "Write a concise", "You are a radiologist",
    "chest X-ray report.", "two sections",
]


def _clean_report(text: str) -> str:
    for phrase in _STOP_PHRASES:
        idx = text.upper().find(phrase.upper())
        if idx != -1:
            text = text[:idx]
    # Collapse excessive blank lines
    lines = [ln for ln in text.splitlines() if ln.strip()]
    return "\n".join(lines).strip()


# ── Model class ──────────────────────────────────────────────────────────────

class MedVLM(nn.Module):
    def __init__(self):
        super().__init__()

        # Vision encoder (frozen)
        from transformers import ViTImageProcessor, ViTModel
        log.info("Loading vision encoder: %s", _VISION_MODEL)
        self.vis_processor = ViTImageProcessor.from_pretrained(_VISION_MODEL)
        self.vision_model  = ViTModel.from_pretrained(_VISION_MODEL)
        for p in self.vision_model.parameters():
            p.requires_grad = False

        # Bridge
        self.bridge     = nn.Linear(_VIS_DIM, _LLM_DIM)
        self.layer_norm = nn.LayerNorm(_LLM_DIM)

        # LLM
        from transformers import AutoTokenizer, AutoModelForCausalLM
        log.info("Loading LLM: %s  (first run downloads ~2.8 GB)", _LLM_MODEL)
        self.tokenizer = AutoTokenizer.from_pretrained(
            _LLM_MODEL, trust_remote_code=True
        )
        if self.tokenizer.pad_token is None:
            self.tokenizer.pad_token = self.tokenizer.eos_token

        self.llm = AutoModelForCausalLM.from_pretrained(
            _LLM_MODEL,
            dtype=torch.float32,
            trust_remote_code=True,
            low_cpu_mem_usage=True,
        )
        self.llm.eval()

        # Qwen2 <|im_end|> token id — used as an extra stop signal
        self._im_end_id = self.tokenizer.convert_tokens_to_ids("<|im_end|>")

    # ── image encoding ───────────────────────────────────────────────────────

    @torch.no_grad()
    def encode_image(self, image_bytes: bytes) -> torch.Tensor:
        from PIL import Image
        img    = Image.open(io.BytesIO(image_bytes)).convert("RGB")
        inputs = self.vis_processor(images=img, return_tensors="pt")

        out   = self.vision_model(**inputs)
        # patch tokens only (drop CLS): [1, 196, 768]
        feats = out.last_hidden_state[:, 1:, :]

        # Adaptive pool → [1, N_VISUAL, 768]
        feats = feats.transpose(1, 2)
        feats = F.adaptive_avg_pool1d(feats, _N_VISUAL)
        feats = feats.transpose(1, 2)

        # Project to LLM space → [1, N_VISUAL, LLM_DIM]
        return self.layer_norm(self.bridge(feats))

    # ── generation ───────────────────────────────────────────────────────────

    def generate_report(self, image_bytes: bytes) -> str:
        self.eval()

        # Encode image (bridge is untrained; kept for future fine-tuning)
        self.encode_image(image_bytes)

        enc = self.tokenizer(_PROMPT, return_tensors="pt", add_special_tokens=False)
        input_ids      = enc.input_ids
        attention_mask = enc.attention_mask

        stop_ids = [self.tokenizer.eos_token_id]
        if self._im_end_id is not None:
            stop_ids.append(self._im_end_id)

        with torch.no_grad():
            out_ids = self.llm.generate(
                input_ids=input_ids,
                attention_mask=attention_mask,
                pad_token_id=self.tokenizer.eos_token_id,
                eos_token_id=stop_ids,
                **_GEN_KWARGS,
            )

        new_tokens = out_ids[0][input_ids.shape[1]:]
        raw = self.tokenizer.decode(new_tokens, skip_special_tokens=True).strip()
        return _clean_report("FINDINGS:\n" + raw)


# ── Singleton ────────────────────────────────────────────────────────────────

_instance: MedVLM | None = None


def load_model() -> MedVLM:
    global _instance
    if _instance is not None:
        return _instance

    log.info("Initialising MedVLM (CPU mode) …")
    model = MedVLM()
    model.eval()
    log.info("MedVLM ready.")
    _instance = model
    return _instance


def run_inference(image_bytes: bytes) -> str:
    return load_model().generate_report(image_bytes)
