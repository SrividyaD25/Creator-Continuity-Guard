import os
import chromadb
from dotenv import load_dotenv
from openai import OpenAI
from sentence_transformers import SentenceTransformer

# Load API key from .env
load_dotenv()

# Connect to OpenRouter
client = OpenAI(
    base_url="https://openrouter.ai/api/v1",
    api_key=os.getenv("OPENROUTER_API_KEY")
)

# LLM we selected
MODEL_ID = "openrouter/free"

# Load our existing embedding model
embedding_model = SentenceTransformer("all-MiniLM-L6-v2")

# Connect to our existing ChromaDB
chroma_client = chromadb.PersistentClient(path="chroma_db")
collection = chroma_client.get_collection(
    name="security_knowledge"
)


def ask_security_rag(query):

    # 1. Convert question into an embedding
    query_vector = embedding_model.encode(query).tolist()

    # 2. Retrieve relevant knowledge from ChromaDB
    results = collection.query(
        query_embeddings=[query_vector],
        n_results=3
    )

    retrieved_chunks = results["documents"][0]

    # 3. Combine retrieved chunks into context
    context = "\n\n".join(retrieved_chunks)

    # 4. Tell the LLM how to use the retrieved knowledge
    system_prompt = """
You are a security assistant.

Answer the user's question using ONLY the security
guidelines provided in the context.

Do not invent information.

If the answer cannot be found in the provided context,
say:

"I cannot find this information in the security guidelines."
"""

    user_prompt = f"""
Security Guidelines:
{context}

User Question:
{query}
"""

    # 5. Send the question + retrieved knowledge to Llama
    response = client.chat.completions.create(
        model=MODEL_ID,
        messages=[
            {
                "role": "system",
                "content": system_prompt
            },
            {
                "role": "user",
                "content": user_prompt
            }
        ],
        temperature=0.1
    )

    # 6. Return the LLM's answer
    return response.choices[0].message.content


# Test our complete RAG pipeline
query = input("\nEnter your security question: ")

answer = ask_security_rag(query)

print("\nQuestion:")
print(query)

print("\nRAG Answer:")
print(answer)