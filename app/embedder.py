"""Real sentence embeddings: all-MiniLM-L6-v2 running locally through ONNX.

No per-token bill, no provider lock-in, and it actually understands meaning:
"money back policy timeline" scores high against "refunds take 5 working days".

The model is downloaded once into a local cache on first use. If the download or
onnxruntime is unavailable the module degrades to a 384-dim hashed vector so the
API never breaks, and reports which mode it is in.
"""
import hashlib, math, os, re, threading

DIM = 384
MODEL = "sentence-transformers/all-MiniLM-L6-v2"
BASE = f"https://huggingface.co/{MODEL}/resolve/main"
FILES = {"model": "onnx/model_quantized.onnx", "tok": "tokenizer.json"}
CACHE = os.environ.get("STEW_EMBED_CACHE", "/tmp/stew-embed")

_lock = threading.Lock()
_state = {"sess": None, "tok": None, "mode": "hashed", "err": ""}


def _download() -> bool:
    import httpx
    os.makedirs(CACHE, exist_ok=True)
    for name, path in FILES.items():
        dest = os.path.join(CACHE, os.path.basename(path))
        if os.path.exists(dest) and os.path.getsize(dest) > 1000:
            continue
        r = httpx.get(f"{BASE}/{path}", follow_redirects=True, timeout=120)
        r.raise_for_status()
        tmp = dest + ".part"
        with open(tmp, "wb") as f:
            f.write(r.content)
        os.replace(tmp, dest)
    return True


def _load():
    if _state["sess"] is not None:
        return
    with _lock:
        if _state["sess"] is not None:
            return
        try:
            import onnxruntime as ort
            from tokenizers import Tokenizer
            _download()
            so = ort.SessionOptions()
            so.intra_op_num_threads = 1
            so.inter_op_num_threads = 1
            _state["sess"] = ort.InferenceSession(
                os.path.join(CACHE, "model_quantized.onnx"), so, providers=["CPUExecutionProvider"])
            _state["tok"] = Tokenizer.from_file(os.path.join(CACHE, "tokenizer.json"))
            _state["tok"].enable_truncation(max_length=256)
            _state["mode"] = "minilm"
        except Exception as e:
            _state["mode"] = "hashed"
            _state["err"] = f"{type(e).__name__}: {e}"[:300]


def mode(try_load: bool = False) -> dict:
    if try_load:
        _load()
    return {"mode": _state["mode"], "dims": DIM,
            "model": MODEL if _state["mode"] == "minilm" else "hashed-fallback",
            "error": _state["err"] or None}


def _hashed(text: str) -> list[float]:
    v = [0.0] * DIM
    for w in re.findall(r"[a-z0-9]+", text.lower()):
        h = int(hashlib.md5(w.encode()).hexdigest(), 16)
        v[h % DIM] += 1.0 if (h >> 8) & 1 else -1.0
    n = math.sqrt(sum(x * x for x in v)) or 1.0
    return [round(x / n, 5) for x in v]


def encode(texts: list[str]) -> list[list[float]]:
    _load()
    if _state["mode"] != "minilm":
        return [_hashed(t) for t in texts]
    import numpy as np
    sess, tok = _state["sess"], _state["tok"]
    encs = tok.encode_batch([t or " " for t in texts])
    ids = np.array([e.ids for e in encs], dtype=np.int64)
    mask = np.array([e.attention_mask for e in encs], dtype=np.int64)
    types = np.zeros_like(ids)
    feeds = {"input_ids": ids, "attention_mask": mask, "token_type_ids": types}
    names = {i.name for i in sess.get_inputs()}
    feeds = {k: v for k, v in feeds.items() if k in names}
    hidden = sess.run(None, feeds)[0]
    m = mask[..., None].astype(np.float32)
    pooled = (hidden * m).sum(axis=1) / np.clip(m.sum(axis=1), 1e-9, None)
    norms = np.linalg.norm(pooled, axis=1, keepdims=True)
    pooled = pooled / np.clip(norms, 1e-9, None)
    return [[round(float(x), 5) for x in row] for row in pooled]
