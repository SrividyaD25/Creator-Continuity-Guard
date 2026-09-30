from pathlib import Path
import chromadb
from sentence_transformers import SentenceTransformer
from langchain_text_splitters import RecursiveCharacterTextSplitter

# 1. Read the knowledge file
file_path = Path("knowledge_base/google_account_security.txt")
text = file_path.read_text(encoding="utf-8")

# 2. Split the document into chunks
splitter = RecursiveCharacterTextSplitter(
    chunk_size=500,
    chunk_overlap=100
)

chunks = splitter.split_text(text)

# 3. Create metadata
documents = []

for i, chunk in enumerate(chunks, 1):
    documents.append({
        "content": chunk,
        "metadata": {
            "source": "Google Account Help",
            "title": "Secure a hacked or compromised Google Account",
            "category": "account_security",
            "chunk_id": i
        }
    })

# 4. Load the embedding model
model = SentenceTransformer("all-MiniLM-L6-v2")

# 5. Connect to our existing ChromaDB
client = chromadb.PersistentClient(path="chroma_db")
collection = client.get_or_create_collection(
    name="security_knowledge"
)

# 6. Create embeddings
texts = [doc["content"] for doc in documents]
embeddings = model.encode(texts).tolist()

# 7. Store everything in ChromaDB
collection.add(
    ids=[f"security_chunk_{i}" for i in range(1, len(documents) + 1)],
    documents=texts,
    embeddings=embeddings,
    metadatas=[doc["metadata"] for doc in documents]
)

print(f"Added {len(documents)} chunks to ChromaDB!")
print("Collection count:", collection.count())