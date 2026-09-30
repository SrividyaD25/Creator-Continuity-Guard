# from pathlib import Path
# import chromadb
# from sentence_transformers import SentenceTransformer
# from langchain_text_splitters import RecursiveCharacterTextSplitter

# # 1. Read the knowledge file
# file_path = Path("knowledge_base/google_account_security.txt")
# text = file_path.read_text(encoding="utf-8")

# # 2. Split the document into chunks
# splitter = RecursiveCharacterTextSplitter(
#     chunk_size=500,
#     chunk_overlap=100
# )

# chunks = splitter.split_text(text)

# # 3. Create metadata
# documents = []

# for i, chunk in enumerate(chunks, 1):
#     documents.append({
#         "content": chunk,
#         "metadata": {
#             "source": "Google Account Help",
#             "title": "Secure a hacked or compromised Google Account",
#             "category": "account_security",
#             "chunk_id": i
#         }
#     })

# # 4. Load the embedding model
# model = SentenceTransformer("all-MiniLM-L6-v2")

# # 5. Connect to our existing ChromaDB
# client = chromadb.PersistentClient(path="chroma_db")
# collection = client.get_or_create_collection(
#     name="security_knowledge"
# )

# # 6. Create embeddings
# texts = [doc["content"] for doc in documents]
# embeddings = model.encode(texts).tolist()

# # 7. Store everything in ChromaDB
# collection.add(
#     ids=[f"security_chunk_{i}" for i in range(1, len(documents) + 1)],
#     documents=texts,
#     embeddings=embeddings,
#     metadatas=[doc["metadata"] for doc in documents]
# )

# print(f"Added {len(documents)} chunks to ChromaDB!")
# print("Collection count:", collection.count())
from pathlib import Path

import chromadb
from langchain_text_splitters import RecursiveCharacterTextSplitter
from sentence_transformers import SentenceTransformer


KNOWLEDGE_BASE_DIR = Path("knowledge_base")
CHROMA_DB_PATH = "chroma_db"
COLLECTION_NAME = "security_knowledge"

splitter = RecursiveCharacterTextSplitter(
    chunk_size=500,
    chunk_overlap=100
)

source_titles = {
    "google_account_security.txt": "Google Account Security Guidance",
    "suspicious_login_pages.txt": "Suspicious Login Pages and Look-Alike Websites",
    "oauth_consent_risks.txt": "Unfamiliar OAuth Consent and Third-Party App Requests",
    "fake_sponsorship_pages.txt": "Fake Sponsorship and Collaboration Page Safety",
    "account_recovery_actions.txt": "Immediate Account-Security and Recovery Actions",
    "browser_incident_response.txt": "Safe Response to Browser-Based Security Warnings"
}

documents = []

for file_path in KNOWLEDGE_BASE_DIR.glob("*.txt"):
    text = file_path.read_text(encoding="utf-8").strip()

    if not text:
        print(f"Skipping empty file: {file_path.name}")
        continue

    chunks = splitter.split_text(text)

    for chunk_number, chunk in enumerate(chunks, start=1):
        documents.append({
            "id": f"{file_path.stem}_chunk_{chunk_number}",
            "content": chunk,
            "metadata": {
                "source_file": file_path.name,
                "title": source_titles.get(file_path.name, file_path.stem),
                "category": file_path.stem,
                "chunk_id": chunk_number
            }
        })

if not documents:
    raise ValueError("No non-empty .txt files were found in knowledge_base.")

print(f"Prepared {len(documents)} chunks from knowledge_base.")

model = SentenceTransformer("all-MiniLM-L6-v2")

client = chromadb.PersistentClient(path=CHROMA_DB_PATH)
collection = client.get_or_create_collection(name=COLLECTION_NAME)

texts = [document["content"] for document in documents]
embeddings = model.encode(texts).tolist()

collection.upsert(
    ids=[document["id"] for document in documents],
    documents=texts,
    embeddings=embeddings,
    metadatas=[document["metadata"] for document in documents]
)

print(f"Upserted {len(documents)} chunks into ChromaDB.")
print("Collection count:", collection.count())