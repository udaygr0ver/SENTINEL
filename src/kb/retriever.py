import os
from functools import lru_cache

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


def get_mitre_mapping(query_text: str, top_k: int = 3):
    """Queries ChromaDB to find matching MITRE ATT&CK techniques."""
    try:
        collection = _get_collection(CHROMA_DB_PATH)
        
        results = collection.query(
            query_texts=[query_text],
            n_results=top_k
        )
        
        matches = []
        if results and results.get("metadatas") and len(results["metadatas"]) > 0:
            for idx in range(len(results["metadatas"][0])):
                meta = results["metadatas"][0][idx]
                doc = results["documents"][0][idx]
                dist = results["distances"][0][idx]
                
                # Simple distance threshold to avoid returning irrelevant stuff
                if dist < 1.5:
                    matches.append({
                        "technique_id": meta.get("technique_id"),
                        "name": meta.get("name"),
                        "description": doc[:500] + "...", # Truncate description for LLM prompt context
                        "distance": dist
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
        results = get_mitre_mapping(query)
        for r in results:
            print(f"- {r['technique_id']}: {r['name']} (Dist: {r['distance']})")
