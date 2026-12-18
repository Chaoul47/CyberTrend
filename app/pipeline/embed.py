"""Text vectors. Uses a multilingual Sentence Transformers model when available;
falls back to TF-IDF (word + character n-grams) so the app always runs offline."""
from __future__ import annotations

import logging
import re
import threading

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from scipy.sparse import hstack

from app.config import settings

log = logging.getLogger("embed")
_model = None
_model_failed = False
_lock = threading.Lock()


def _load():
    global _model, _model_failed
    if _model is not None or _model_failed:
        return _model
    with _lock:
        if _model is None and not _model_failed:
            try:
                from sentence_transformers import SentenceTransformer
                _model = SentenceTransformer(settings.embed_model)
                log.info("embeddings: %s", settings.embed_model)
            except Exception as ex:
                _model_failed = True
                log.warning("embeddings model unavailable (%s); using TF-IDF fallback", ex)
    return _model


def backend() -> str:
    return "sentence-transformers" if _load() is not None else "tfidf"


# Fallback only: map common security wording to one form so TF-IDF can link paraphrases.
# The real semantic condition (Sentence Transformers) does not use this.
_CANON = [
    (r"\b(multi[- ]?factor|second[- ]?factor|2fa|two[- ]factor|mfa|authenticator)\b", " mfa "),
    (r"\b(re-?enrol(?:l|lment|ling|led)?|enrol(?:l|lment|ling|led)?|re-?enroll\w*|enroll\w*|renewal|renew\w*|reset\w*|verify)\b", " enroll "),
    (r"\b(sign[- ]?in|log[- ]?in|login|logon|credential\w*|password\w*)\b", " login "),
    (r"\b(fake|fraudulent|phishing|phish\w*|bogus|scam\w*|spoofed|suspicious|weird|rogue|malicious)\b", " phish "),
    (r"\b(university|campus|students?|college|staff|school)\b", " campus "),
    (r"\b(e-?mails?|messages?|prompts?|links?)\b", " email "),
    (r"\b(flaw|bug|vulnerabilit\w*|cve-\d+-\d+)\b", " vuln "),
    (r"\b(exploit\w*|in the wild|scanning|attack\w*)\b", " exploit "),
    (r"\b(patch\w*|update\w*|firmware|fix\w*)\b", " patch "),
    (r"\b(cookies?|session tokens?|sessions?)\b", " cookie "),
    (r"\b(extensions?|add-?ons?|plugins?)\b", " extension "),
]


def _canon(t: str) -> str:
    import re
    t = t.lower()
    for pat, rep in _CANON:
        t = re.sub(pat, rep, t)
    return t


def encode(texts: list[str]) -> np.ndarray:
    """L2-normalized vectors for all texts, in one shared space."""
    if not texts:
        return np.zeros((0, 1))
    m = _load()
    if m is not None:
        v = m.encode(texts, normalize_embeddings=True, show_progress_bar=False)
        return np.asarray(v, dtype=np.float32)
    texts = [_canon(re.sub(r"#[\w\u0600-\u06FF]+", " ", t)) for t in texts]
    words = TfidfVectorizer(analyzer="word", ngram_range=(1, 2), sublinear_tf=True, min_df=1,
                            token_pattern=r"(?u)[\w؀-ۿ][\w؀-ۿ-]+")
    chars = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True, min_df=1)
    try:
        X = hstack([words.fit_transform(texts), 0.5 * chars.fit_transform(texts)]).tocsr()
    except ValueError:
        X = chars.fit_transform(texts)
    if X.shape[0] > 300:  # large batches: compress (LSA) to keep memory small
        from sklearn.decomposition import TruncatedSVD
        k = min(256, X.shape[0] - 1, X.shape[1] - 1)
        X = TruncatedSVD(n_components=k, random_state=0).fit_transform(X).astype(np.float32)
    else:
        X = X.toarray().astype(np.float32)
    n = np.linalg.norm(X, axis=1, keepdims=True)
    n[n == 0] = 1
    return X / n
