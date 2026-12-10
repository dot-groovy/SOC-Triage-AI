import re
import sys

import chromadb
import ollama

from .config import DATA_DIR, OLLAMA_EMBED_MODEL
from .mitre import load_techniques

COLLECTION = "mitre_attack"
MAX_DESCRIPTION = 600

_client = chromadb.PersistentClient(path=str(DATA_DIR / "chroma"))
collection = _client.get_or_create_collection(COLLECTION, metadata={"hnsw:space": "cosine"})


def _embed(texts: list[str]) -> list[list[float]]:
    return ollama.embed(model=OLLAMA_EMBED_MODEL, input=texts)["embeddings"]


def _clean(text: str) -> str:
    text = re.sub(r"\(Citation:[^)]*\)", "", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    return re.sub(r"\s+", " ", text).strip()


def _document(t: dict) -> str:
    return (
        f"{t['id']} - {t['name']}\n"
        f"Tactics: {t['tactics']}\nPlatforms: {t['platforms']}\n"
        f"{_clean(t['description'])[:MAX_DESCRIPTION]}"
    )


def build_index(batch_size: int = 50) -> None:
    indexed = set(collection.get(include=[])["ids"])
    techniques = [t for t in load_techniques() if t["id"] not in indexed]
    print(f"{len(indexed)} already indexed, {len(techniques)} missing")
    for i in range(0, len(techniques), batch_size):
        batch = techniques[i : i + batch_size]
        docs = [_document(t) for t in batch]
        collection.upsert(
            ids=[t["id"] for t in batch],
            documents=docs,
            embeddings=_embed([f"search_document: {d}" for d in docs]),
            metadatas=[{"name": t["name"], "tactics": t["tactics"], "url": t["url"]} for t in batch],
        )
        print(f"Indexed {min(i + batch_size, len(techniques))}/{len(techniques)}")


def rebuild_index() -> None:
    global collection
    _client.delete_collection(COLLECTION)
    collection = _client.get_or_create_collection(COLLECTION, metadata={"hnsw:space": "cosine"})
    build_index()


def _by_name(text: str, max_results: int = 3) -> list[dict]:
    everything = collection.get(include=["metadatas", "documents"])
    found = []
    for i, m, d in zip(everything["ids"], everything["metadatas"], everything["documents"]):
        name = m["name"]
        if len(name) >= 3 and re.search(rf"(?<!\w){re.escape(name)}(?!\w)", text, re.IGNORECASE):
            found.append({"id": i, "name": name, "document": d, "distance": None})
    found.sort(key=lambda r: -len(r["name"]))
    return found[:max_results]


def get_techniques(ids: list[str]) -> list[dict]:
    if not ids:
        return []
    res = collection.get(ids=ids, include=["metadatas", "documents"])
    return [
        {"id": i, "name": m["name"], "document": d, "distance": None}
        for i, m, d in zip(res["ids"], res["metadatas"], res["documents"])
    ]


def search(text: str, k: int = 5, original_text: str = "") -> list[dict]:
    res = collection.query(query_embeddings=_embed([f"search_query: {text[:2000]}"]), n_results=k)
    vector_hits = [
        {"id": i, "name": m["name"], "document": d, "distance": dist}
        for i, m, d, dist in zip(res["ids"][0], res["metadatas"][0], res["documents"][0], res["distances"][0])
    ]
    results = {}
    for r in _by_name(f"{text}\n{original_text}") + vector_hits:
        results.setdefault(r["id"], r)
    return list(results.values())


if __name__ == "__main__":
    rebuild_index() if "--rebuild" in sys.argv else build_index()
