"""Download open-source models into the image so the app works offline:
- multilingual sentence embeddings (groups EN/FR/AR posts about the same story)
- Argos Translate packages en<->ar and en<->fr
"""
import os

model = os.environ.get("CT_EMBED_MODEL", "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2")
try:
    from sentence_transformers import SentenceTransformer
    SentenceTransformer(model)
    print("embeddings ready:", model)
except Exception as ex:
    print("embeddings download skipped:", ex)

if os.environ.get("CT_ARGOS") != "1":
    print("argos skipped (build with ARGOS=1 to include)")
    raise SystemExit(0)

try:
    import argostranslate.package as pkg
    pkg.update_package_index()
    wanted = {("en", "ar"), ("ar", "en"), ("en", "fr"), ("fr", "en")}
    for p in pkg.get_available_packages():
        if (p.from_code, p.to_code) in wanted:
            pkg.install_from_path(p.download())
            print("argos installed:", p.from_code, "->", p.to_code)
except Exception as ex:
    print("argos download skipped:", ex)
