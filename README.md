# Cybersecurity Hybrid GraphRAG Incident Response System

A Hybrid Cybersecurity GraphRAG system using LangChain, FAISS, Neo4j, Groq Llama, and Streamlit for intelligent cybersecurity incident response, threat hunting, and MITRE ATT&CK-aware reasoning.

---

# Features

- Hybrid Retrieval (Vector + Graph)
- Neo4j Knowledge Graph
- FAISS Vector Database
- LangChain RAG Pipeline
- CrossEncoder Reranking
- MITRE ATT&CK Mapping
- Cybersecurity Incident Response
- Threat Hunting Support
- Streamlit SOC Interface
- Evaluation Framework
- Grounded LLM Responses
- Hallucination Reduction
- Graph-aware Retrieval

---

# Architecture

User Query
↓
Entity Extraction
↓
Vector Retrieval (FAISS)
+
Graph Retrieval (Neo4j)
↓
CrossEncoder Reranking
↓
Hybrid Context Aggregation
↓
Groq Llama Reasoning
↓
Grounded Cybersecurity Response

---

# Technologies Used

- Python
- LangChain
- FAISS
- Neo4j
- Groq API
- HuggingFace Embeddings
- SentenceTransformers
- Streamlit
- MITRE ATT&CK

---

# Project Structure

```bash
Cybersecurity_rag_langchain/
│
├── app.py
├── ingest.py
├── query.py
├── neo4j_db.py
├── simple_evaluate.py
├── requirements.txt
├── README.md
├── .gitignore
│
├── data/
│   ├── ransomware.txt
│   ├── phishing.txt
│   ├── kerberos_attacks.txt
│   ├── lolbins.txt
│   └── ...
│
├── faiss_index/
│
└── evaluation_results/
```

# Installation

## Clone Repository

```bash
git clone https://github.com/Rumanakhaisar8205/Cybersecurity_rag_langchain.git

cd Cybersecurity_rag_langchain
```

## Create Virtual Environment

```bash
python -m venv venv
```

## Activate Environment

### Windows

```bash
venv\Scripts\activate
```

### Linux/Mac

```bash
source venv/bin/activate
```

## Install Dependencies

```bash
pip install -r requirements.txt
```

---

# Environment Variables

Create a `.env` file:

```env
GROQ_API_KEY=your_api_key_here
NEO4J_URI=bolt://localhost:7687
NEO4J_USERNAME=neo4j
NEO4J_PASSWORD=your_password
```

---

# Run Ingestion

```bash
python ingest.py
```

---

# Run Streamlit App

```bash
streamlit run app.py
```

---

# Run Evaluation

```bash
python simple_evaluate.py
```

---

# Evaluation Metrics

- Semantic Similarity
- Faithfulness
- Context Precision
- Context Recall
- Graph Contribution
- Vector Contribution
- Graph Context Fill Rate

---

# Current Results

| Metric | Score |
|---|---|
| Similarity | ~0.64 |
| Faithfulness | ~0.66 |
| Context Precision | ~0.84 |
| Context Recall | ~0.63 |
| Graph Fill Rate | 100% |

---

# Sample Capabilities

- Detect Kerberoasting activity
- Analyze Pass-the-Hash attacks
- MITRE ATT&CK mapping
- LOLBIN abuse detection
- DNS tunneling detection
- Sysmon event analysis
- Memory forensics support
- Incident response guidance

---

# Future Improvements

- Automatic Graph Extraction
- Real-time SIEM Integration
- CVE Feed Integration
- Threat Intelligence APIs
- Multi-Agent SOC Workflows
- Advanced Graph Analytics

---

# Author

Rumanakhaisar Pattankudi

---

# License

MIT License
