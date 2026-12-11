import math
import re
import sys

import chromadb
import ollama

from .config import DATA_DIR, OLLAMA_EMBED_MODEL
from .mitre import load_techniques

COLLECTION = "mitre_attack"
MAX_DESCRIPTION = 600
_STOP = frozenset(
    "that this with from into they them their your have been were will when what which where "
    "while after before about over under other such only also more most some than then using "
    "used use may can not for and the".split()
)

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


def _tokens(text: str) -> set[str]:
    return {word for word in re.findall(r"[a-z0-9]{4,}", text.lower()) if word not in _STOP and not word.isdigit()}


def _rows() -> list[tuple]:
    everything = collection.get(include=["metadatas", "documents"])
    return list(zip(everything["ids"], everything["metadatas"], everything["documents"]))


def _by_name(text: str, rows: list[tuple], max_results: int = 3) -> list[dict]:
    found = []
    for technique_id, meta, document in rows:
        name = meta["name"]
        if len(name) >= 3 and re.search(rf"(?<!\w){re.escape(name)}(?!\w)", text, re.IGNORECASE):
            found.append({"id": technique_id, "name": name, "document": document, "distance": None})
    found.sort(key=lambda row: -len(row["name"]))
    return found[:max_results]


_catalog: list[tuple] | None = None


def _catalog_rows() -> list[tuple]:
    global _catalog
    if _catalog is None:
        _catalog = [
            (technique["id"], {"name": technique["name"]}, f"{technique['name']}\n{technique['description']}")
            for technique in load_techniques()
        ]
    return _catalog


def _lexical(text: str, rows: list[tuple], k: int) -> list[dict]:
    query = _tokens(text)
    if not query or not rows:
        return []
    parsed = [(technique_id, meta, document, _tokens(document or "")) for technique_id, meta, document in rows]
    counts: dict[str, int] = {}
    for _, _, _, tokens in parsed:
        for word in tokens:
            counts[word] = counts.get(word, 0) + 1
    scored = []
    size = len(parsed)
    for technique_id, meta, document, tokens in parsed:
        weight = sum(math.log((size + 1) / (counts[word] + 1)) for word in query if word in tokens)
        if weight:
            scored.append((weight, {"id": technique_id, "name": meta["name"], "document": document, "distance": None}))
    scored.sort(key=lambda item: -item[0])
    return [row for _, row in scored[:k]]


def _fuse(lists: list[list[dict]], k: int, constant: int = 60) -> list[dict]:
    scores: dict[str, float] = {}
    rows: dict[str, dict] = {}
    for result in lists:
        for rank, row in enumerate(result, start=1):
            scores[row["id"]] = scores.get(row["id"], 0) + 1 / (constant + rank)
            rows.setdefault(row["id"], row)
    ordered = sorted(scores, key=lambda technique_id: scores[technique_id], reverse=True)
    return [rows[technique_id] for technique_id in ordered[:k]]


def get_techniques(ids: list[str]) -> list[dict]:
    if not ids:
        return []
    res = collection.get(ids=ids, include=["metadatas", "documents"])
    return [
        {"id": i, "name": m["name"], "document": d, "distance": None}
        for i, m, d in zip(res["ids"], res["metadatas"], res["documents"])
    ]


def search(text: str, k: int = 5, original_text: str = "") -> list[dict]:
    query = f"{text}\n{original_text}".strip()
    rows = _rows()
    vector_hits = []
    try:
        res = collection.query(query_embeddings=_embed([f"search_query: {text[:2000]}"]), n_results=k)
        vector_hits = [
            {"id": i, "name": m["name"], "document": d, "distance": dist}
            for i, m, d, dist in zip(res["ids"][0], res["metadatas"][0], res["documents"][0], res["distances"][0])
        ]
    except Exception:
        if not rows:
            raise
    lexical_hits = _lexical(query, _catalog_rows(), max(k, 10))
    fused = _fuse([vector_hits, lexical_hits], k)
    results = {}
    for row in _by_name(query, rows) + fused:
        results.setdefault(row["id"], row)
    return list(results.values())


if __name__ == "__main__":
    rebuild_index() if "--rebuild" in sys.argv else build_index()
