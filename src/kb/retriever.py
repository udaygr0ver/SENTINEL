from __future__ import annotations

import os
from functools import lru_cache
from typing import Any

import chromadb
from chromadb.utils import embedding_functions

_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHROMA_DB_PATH = os.environ.get("SENTINEL_CHROMA_DIR", os.path.join(_PROJECT_ROOT, "data", "chroma_db"))


@lru_cache(maxsize=2)
def _get_collection(db_path: str):
    """Cache the persistent ChromaDB client and SentenceTransformer embedding model."""
    client = chromadb.PersistentClient(path=db_path)
    embed_fn = embedding_functions.SentenceTransformerEmbeddingFunction(model_name="all-MiniLM-L6-v2")
    return client.get_collection(name="mitre_attack", embedding_function=embed_fn)


def clear_mitre_cache() -> None:
    """Clear the cached ChromaDB collection handle after re-indexing."""
    _get_collection.cache_clear()


def get_mitre_mapping(
    query_text: str,
    top_k: int = 3,
    category: str | None = None,
    db_path: str | None = None,
) -> list[dict[str, Any]]:
    """Queries ChromaDB for ATT&CK techniques, intrusion-set groups, software tools, or mitigations."""
    try:
        collection = _get_collection(db_path or CHROMA_DB_PATH)
        query_kwargs: dict[str, Any] = {"query_texts": [query_text], "n_results": top_k}
        cat = (category or "").strip().lower()
        if cat in ("technique", "group", "software", "mitigation"):
            query_kwargs["where"] = {"category": cat}

        try:
            results = collection.query(**query_kwargs)
        except Exception:
            # Fallback if an older ChromaDB index lacks `category` metadata
            query_kwargs.pop("where", None)
            results = collection.query(**query_kwargs)

        matches: list[dict[str, Any]] = []
        if results and results.get("metadatas") and len(results["metadatas"]) > 0:
            for idx in range(len(results["metadatas"][0])):
                meta = results["metadatas"][0][idx]
                doc = results["documents"][0][idx]
                dist = results["distances"][0][idx]
                if dist < 1.5:
                    matches.append({
                        "technique_id": meta.get("technique_id"),
                        "category": meta.get("category", "technique"),
                        "name": meta.get("name"),
                        "description": f"{doc[:500]}...",
                        "distance": dist,
                    })
        return matches
    except Exception as e:
        print(f"Error querying ChromaDB: {e}")
        return []


if __name__ == "__main__":
    import sys

    if len(sys.argv) > 1:
        query = sys.argv[1]
        print(f"Querying MITRE for: {query}")
        for r in get_mitre_mapping(query):
            print(f"- [{r['category']}] {r['technique_id']}: {r['name']} (Dist: {r['distance']:.3f})")
