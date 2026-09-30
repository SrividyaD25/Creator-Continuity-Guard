import chromadb

client = chromadb.PersistentClient(path="chroma_db")

collection = client.get_or_create_collection(
    name="security_knowledge"
)

print("Vector database created!")
print("Collection:", collection.name)