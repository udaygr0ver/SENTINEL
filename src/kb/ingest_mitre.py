from __future__ import annotations

import os
from collections import defaultdict
from typing import Any

import chromadb
import requests
from chromadb.utils import embedding_functions

_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MITRE_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
CHROMA_DB_PATH = os.environ.get("SENTINEL_CHROMA_DIR", os.path.join(_PROJECT_ROOT, "data", "chroma_db"))

_STIX_CATEGORY_MAP = {
    "attack-pattern": "technique",
    "intrusion-set": "group",
    "malware": "software",
    "tool": "software",
    "course-of-action": "mitigation",
}


def parse_stix_objects(stix_data: dict[str, Any]) -> tuple[list[str], list[dict[str, Any]], list[str]]:
    """Extract ATT&CK Techniques, Groups, Malware/Tools, and Mitigations from STIX 2.1 JSON."""
    objects = stix_data.get("objects", []) or []
    by_id = {obj.get("id"): obj for obj in objects if isinstance(obj, dict) and obj.get("id")}

    rel_links: dict[str, list[str]] = defaultdict(list)
    for obj in objects:
        if obj.get("type") == "relationship":
            src = obj.get("source_ref")
            tgt = obj.get("target_ref")
            rtype = obj.get("relationship_type")
            if src in by_id and tgt in by_id and rtype in ("uses", "mitigates"):
                src_name = by_id[src].get("name", src)
                tgt_name = by_id[tgt].get("name", tgt)
                rel_links[src].append(f"{rtype} {tgt_name}")
                rel_links[tgt].append(f"{rtype} by {src_name}" if rtype == "mitigates" else f"used by {src_name}")

    docs: list[str] = []
    metadatas: list[dict[str, Any]] = []
    ids: list[str] = []

    for obj in objects:
        stype = str(obj.get("type") or "")
        category = _STIX_CATEGORY_MAP.get(stype)
        if not category or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue

        ext_refs = obj.get("external_references", []) or []
        ext_id = None
        for ref in ext_refs:
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                ext_id = str(ref["external_id"])
                break
        if not ext_id:
            continue

        name = str(obj.get("name") or ext_id)
        desc = str(obj.get("description") or "")[:1800]
        extra_rels = "; ".join(rel_links.get(obj.get("id", ""), [])[:6])
        doc_text = f"ID: {ext_id} [{category.upper()}]\nName: {name}\nDescription: {desc}"
        if extra_rels:
            doc_text += f"\nRelations: {extra_rels}"

        docs.append(doc_text)
        metadatas.append({"technique_id": ext_id, "name": name, "category": category})
        ids.append(ext_id)

    return docs, metadatas, ids


def ingest_stix_bundle(stix_data: dict[str, Any], db_path: str | None = None) -> int:
    """Embed and upsert a STIX 2.1 bundle into the local ChromaDB mitre_attack collection."""
    target_db = db_path or CHROMA_DB_PATH
    client = chromadb.PersistentClient(path=target_db)
    embed_fn = embedding_functions.SentenceTransformerEmbeddingFunction(model_name="all-MiniLM-L6-v2")
    collection = client.get_or_create_collection(
        name="mitre_attack",
        embedding_function=embed_fn,
        metadata={"hnsw:space": "cosine"},
    )
    docs, metadatas, ids = parse_stix_objects(stix_data)
    if not docs:
        return 0
    batch_size = 500
    for i in range(0, len(docs), batch_size):
        collection.upsert(
            documents=docs[i : i + batch_size],
            metadatas=metadatas[i : i + batch_size],
            ids=ids[i : i + batch_size],
        )
    return len(docs)


def get_kb_stats(db_path: str | None = None) -> dict[str, Any]:
    """Return local ChromaDB MITRE ATT&CK document counts broken down by STIX category."""
    target_db = db_path or CHROMA_DB_PATH
    categories = {"technique": 0, "group": 0, "software": 0, "mitigation": 0, "other": 0}
    try:
        client = chromadb.PersistentClient(path=target_db)
        col = client.get_collection(name="mitre_attack")
        res = col.get(include=["metadatas"])
        metas = res.get("metadatas") or []
        for meta in metas:
            cat = str((meta or {}).get("category") or "technique").lower()
            if cat in categories:
                categories[cat] += 1
            else:
                categories["other"] += 1
        return {
            "available": True,
            "db_path": target_db,
            "total_documents": len(metas),
            "categories": categories,
        }
    except Exception:
        return {
            "available": False,
            "db_path": target_db,
            "total_documents": 0,
            "categories": categories,
        }


def ingest_mitre() -> None:
    print("Downloading MITRE ATT&CK STIX 2.1 data...")
    response = requests.get(MITRE_URL, timeout=60)
    response.raise_for_status()
    count = ingest_stix_bundle(response.json())
    print(f"Ingestion complete ({count} ATT&CK techniques, groups, software, and mitigations indexed).")


if __name__ == "__main__":
    ingest_mitre()
