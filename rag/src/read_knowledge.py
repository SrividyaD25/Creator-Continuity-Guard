from pathlib import Path
from langchain_text_splitters import RecursiveCharacterTextSplitter

file_path = Path("knowledge_base/google_account_security.txt")

text = file_path.read_text(encoding="utf-8")

splitter = RecursiveCharacterTextSplitter(
    chunk_size=500,
    chunk_overlap=100
)

chunks = splitter.split_text(text)

documents = []

for i, chunk in enumerate(chunks, 1):
    document = {
        "content": chunk,
        "metadata": {
            "source": "Google Account Help",
            "title": "Secure a hacked or compromised Google Account",
            "category": "account_security",
            "chunk_id": i
        }
    }

    documents.append(document)

print(f"Created {len(documents)} structured chunks.")

for doc in documents:
    print("\n--- CHUNK", doc["metadata"]["chunk_id"], "---")
    print("Source:", doc["metadata"]["source"])
    print("Category:", doc["metadata"]["category"])
    print("Content:")
    print(doc["content"])