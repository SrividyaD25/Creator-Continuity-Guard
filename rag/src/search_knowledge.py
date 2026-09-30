import chromadb
from sentence_transformers import SentenceTransformer

# Load embedding model
model = SentenceTransformer("all-MiniLM-L6-v2")

# Connect to our vector database
client = chromadb.PersistentClient(path="chroma_db")
collection = client.get_collection("security_knowledge")

# User's question
# query = "How can I secure my Google account if I suspect it has been hacked?"
query = "What should a creator do after approving access for an unfamiliar OAuth app?"

# Convert the question into a vector
query_embedding = model.encode(query).tolist()

# Search for the most relevant chunks
results = collection.query(
    query_embeddings=[query_embedding],
    n_results=2
)

print("Query:", query)

print("\nMost relevant knowledge:\n")

for i, document in enumerate(results["documents"][0], 1):
    print(f"--- RESULT {i} ---")
    print(document)
    print("Metadata:", results["metadatas"][0][i - 1])