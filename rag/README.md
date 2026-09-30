# RAG Module

This module retrieves security guidance from local knowledge documents and generates a grounded response using OpenRouter.

## Components

- Embedding model: `sentence-transformers/all-MiniLM-L6-v2`
- Vector database: ChromaDB
- LLM provider: OpenRouter
- Knowledge source: local documents in `knowledge_base/`

## Setup

```powershell
cd rag
python -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Create `.env` from `.env.example` and set:

```env
OPENROUTER_API_KEY=your_private_key_here
```

## Build the vector database

```powershell
python src/create_vector_db.py
python src/add_embeddings.py
```

## Test retrieval

```powershell
python src/search_knowledge.py
```

## Run the RAG command-line prototype

```powershell
python src/rag_pipeline.py
```

## Privacy

Do not place passwords, OTPs, cookies, session tokens, complete OAuth URLs, private documents, or real user data in the knowledge base or prompts.