import logging
import os
from pathlib import Path
import numpy as np
import faiss
from sentence_transformers import SentenceTransformer
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import threading
import time
import pickle

logger = logging.getLogger("emmu.skills")

# ------------------------------
# Config
# ------------------------------
SKILLS_PATH = Path("templates/.skills")
INDEX_FILE = Path("templates/.skills_index.faiss")
META_FILE = Path("templates/.skills_meta.pkl")
CHUNK_SIZE = 800
EMBED_MODEL_NAME = "all-MiniLM-L6-v2"
MCP_MODE = os.getenv("EMMU_MCP_MODE", "false").lower() == "true"
DISABLE_WATCHER = os.getenv("EMMU_DISABLE_SKILLS_WATCHER", "false").lower() == "true"
LAZY_INIT = os.getenv("EMMU_LAZY_SKILLS_INIT", "false").lower() == "true"

if not SKILLS_PATH.exists():
    SKILLS_PATH.mkdir(parents=True)

# ------------------------------
# Globals
# ------------------------------
documents = []
metadatas = []
INDEX = None
model = None
index_lock = threading.Lock()


# ------------------------------
# Lazy Model Loader
# ------------------------------
def get_model():
    global model
    if model is None:
        logger.info("[RAG] Loading embedding model lazily...")
        model = SentenceTransformer(EMBED_MODEL_NAME)
    return model


# ------------------------------
# Load + Chunk
# ------------------------------
def load_and_chunk():
    global documents, metadatas
    documents = []
    metadatas = []

    files = list(SKILLS_PATH.glob("*.md"))
    for file in files:
        text = file.read_text(encoding="utf-8")
        chunks = [text[i:i+CHUNK_SIZE] for i in range(0, len(text), CHUNK_SIZE)]
        for chunk in chunks:
            documents.append(chunk)
            metadatas.append(file.stem)

    logger.info(f"[RAG] Loaded {len(documents)} chunks from {len(files)} files")


# ------------------------------
# Build + Save Index
# ------------------------------
def build_index():
    global INDEX

    if not documents:
        logger.warning("[RAG] No documents to index")
        return

    model = get_model()
    embeddings = model.encode(documents, convert_to_numpy=True)

    dimension = embeddings.shape[1]
    idx = faiss.IndexFlatL2(dimension)
    idx.add(np.array(embeddings))

    INDEX = idx

    # Save to disk
    faiss.write_index(INDEX, str(INDEX_FILE))
    with open(META_FILE, "wb") as f:
        pickle.dump((documents, metadatas), f)

    logger.info(f"[RAG] Index built and saved ({INDEX.ntotal} vectors)")


# ------------------------------
# Load Index From Disk
# ------------------------------
def load_index():
    global INDEX, documents, metadatas

    if INDEX_FILE.exists() and META_FILE.exists():
        INDEX = faiss.read_index(str(INDEX_FILE))
        with open(META_FILE, "rb") as f:
            documents, metadatas = pickle.load(f)
        logger.info(f"[RAG] Loaded existing index ({INDEX.ntotal} vectors)")
        return True

    return False


def ensure_index_loaded():
    global INDEX

    if INDEX is not None:
        return

    with index_lock:
        if INDEX is not None:
            return
        if load_index():
            return
        logger.info("[RAG] No saved index found. Building on first use...")
        load_and_chunk()
        build_index()


# ------------------------------
# RAG Search
# ------------------------------
def search_skills(query: str, k: int = 3) -> str:
    global INDEX

    ensure_index_loaded()

    if INDEX is None:
        logger.warning("[RAG] No index loaded")
        return "No skills indexed."

    model = get_model()
    query_vector = model.encode([query], convert_to_numpy=True)

    with index_lock:
        distances, indices = INDEX.search(np.array(query_vector), k)

    results = []
    for idx in indices[0]:
        if idx < len(documents):
            results.append(f"# {metadatas[idx]}\n{documents[idx]}")

    return "\n\n".join(results) if results else "No relevant skills found."


# ------------------------------
# Watchdog Handler
# ------------------------------
class SkillsFolderHandler(FileSystemEventHandler):
    def on_any_event(self, event):
        if not event.is_directory and event.src_path.endswith(".md"):
            logger.info("[RAG WATCHER] Skill change detected. Rebuilding index...")
            with index_lock:
                load_and_chunk()
                build_index()


# ------------------------------
# Start Watcher
# ------------------------------
def start_watcher():
    observer = Observer()
    observer.schedule(SkillsFolderHandler(), str(SKILLS_PATH), recursive=True)
    observer.start()
    logger.info("[RAG WATCHER] Monitoring skills folder...")

    while True:
        time.sleep(1)


# ------------------------------
# Initialize (FAST STARTUP)
# ------------------------------
if not LAZY_INIT:
    with index_lock:
        if not load_index():
            logger.info("[RAG] No saved index found. Building first time...")
            load_and_chunk()
            build_index()

if not DISABLE_WATCHER and not MCP_MODE:
    watcher_thread = threading.Thread(target=start_watcher, daemon=True)
    watcher_thread.start()
