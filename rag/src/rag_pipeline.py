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
    retrieved_metadatas = results["metadatas"][0]

    # 3. Combine retrieved chunks into context
    context = "\n\n".join(retrieved_chunks)

    # 4. Tell the LLM how to use the retrieved knowledge
    system_prompt = """
You are a privacy-conscious browser-security assistant for independent content creators.

Use ONLY the supplied Security Guidelines as factual support.

The browser extension observes risk signals. These are not proof that an
account has been hacked, phished, or compromised.

Rules:
1. Do not claim compromise is confirmed.
2. Do not invent actions, facts, URLs, reporting channels, time periods,
   product features, or technical details that are not present in the
   Security Guidelines.
3. Do not ask for passwords, OTPs, recovery codes, cookies, session tokens,
   OAuth tokens, private documents, or API keys.
4. If an action is not supported by the Security Guidelines, do not include it.
5. Clearly state that the user should use an official service page rather
   than interacting further with an unfamiliar page.
6. Do not claim that an application, device, account event, or session is
   associated with a specific domain unless that association appears explicitly
   in the supplied incident evidence or Security Guidelines.
7. Use the terms in the Security Guidelines where possible. For example,
   use "recent devices" rather than "active sessions" if the guidelines
   refer to recent devices.
8. Keep the response concise and creator-friendly.

Return exactly these three sections:

Possible risk:
- A cautious explanation based on the incident signals.

Actions supported by the security guidelines:
- 3 to 5 numbered actions, but include only actions supported by the context.

Limitation:
- One sentence stating that the signals do not confirm compromise.

If the guidelines do not contain enough relevant information, say:
"I cannot find enough guidance in the security knowledge base for this incident."
"""

    user_prompt = f"""
Security Guidelines:
{context}

Observed Incident:
{query}

Generate the response using only the Security Guidelines above.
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

    retrieved_sources = sorted({
    metadata.get("source_file", "unknown")
    for metadata in retrieved_metadatas
    })

    return {
        "answer": response.choices[0].message.content,
        "retrievedSources": retrieved_sources
    }


# Test our complete RAG pipeline
# query = input("\nEnter your security question: ")

# answer = ask_security_rag(query)

# print("\nQuestion:")
# print(query)

# print("\nRAG Answer:")
# print(answer)
if __name__ == "__main__":
    query = input("\nEnter your security question: ")

    result = ask_security_rag(query)

    print("\nQuestion:")
    print(query)

    print("\nRAG Answer:")
    print(result["answer"])

    print("\nRetrieved sources:")
    for source in result["retrievedSources"]:
        print("-", source)