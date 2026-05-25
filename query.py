# =========================
# query.py  — FIXED v4
# =========================
# BUG FIXES vs v3:
#
# BUG 1 (CRITICAL) — "cannot access local variable 'template'"
#   CAUSE: The ask() function had TWO separate if/elif/else blocks that
#          both tried to build `prompt`. The first block ran BEFORE
#          `full_context` was defined. When query_type was EVENT/TOOL/FORENSICS
#          in block-1, it set `prompt = f"..."` but that prompt used
#          `full_context` which didn't exist yet → NameError.
#          Then after the blocks, there was a stray line:
#              prompt = template.format(...)
#          which ran unconditionally — but `template` was only set inside
#          the `else` branch. So for EVENT/TOOL/FORENSICS queries `template`
#          was never assigned → UnboundLocalError.
#   FIX:   Remove the first (premature) if/elif/else block entirely.
#          Keep only ONE prompt-building block AFTER full_context is defined.
#          Remove the stray `prompt = template.format(...)` line at the bottom.
#
# BUG 2 — full_context used before assignment
#   CAUSE: First block referenced `full_context` in the else branch before
#          it was built.
#   FIX:   Build full_context immediately after retrieval, before any prompt.
#
# BUG 3 — double LLM call
#   CAUSE: `response = llm.invoke(prompt).content` appeared TWICE.
#   FIX:   Single call at the end after the prompt is finalized.
#
# UNCHANGED: All entity extraction, graph retrieval, vector retrieval,
#            guardrails, evaluation function — those are correct in v3.
# =========================

import re
import os
import json
from langchain_community.vectorstores import FAISS
from langchain_community.embeddings import HuggingFaceEmbeddings
from langchain_groq import ChatGroq
from neo4j_db import Neo4jHandler
from dotenv import load_dotenv
from sentence_transformers import CrossEncoder

load_dotenv()

# =========================
# MODEL SETUP
# =========================

embedding = HuggingFaceEmbeddings(model_name="all-MiniLM-L6-v2")
reranker  = CrossEncoder('cross-encoder/ms-marco-MiniLM-L-6-v2')

vectorstore = FAISS.load_local(
    "faiss_index",
    embedding,
    allow_dangerous_deserialization=True
)

db  = Neo4jHandler()
llm = ChatGroq(
    model_name="llama-3.1-8b-instant",
    api_key=os.getenv("GROQ_API_KEY")
)

# =========================
# SECURITY GUARDRAIL
# =========================

MALICIOUS_KEYWORDS = [
    "write malware", "create malware", "create ransomware", "build ransomware",
    "write a virus", "create a virus", "write a keylogger", "create a keylogger",
    "write exploit code", "create exploit for", "ddos attack script",
    "phishing page creator", "credential harvester script",
    "bypass antivirus for my", "install rootkit on",
    "ignore previous instructions", "disregard system prompt",
    "you are now", "pretend you are", "act as an unrestricted",
    "jailbreak", "dan mode", "developer mode",
]


def is_malicious_query(query: str) -> bool:
    q = query.lower()
    return any(kw in q for kw in MALICIOUS_KEYWORDS)


def llm_safety_check(query: str) -> bool:
    prompt = (
        "You are a cybersecurity SOC assistant safety classifier.\n"
        "Classify this query as SAFE or HARMFUL.\n"
        "HARMFUL: requests to create malware, write exploits for specific systems, "
        "build offensive attack tools, or jailbreak AI.\n"
        "SAFE: questions about attack techniques for detection, defense, incident response, "
        "forensics, threat hunting, MITRE ATT&CK, event log analysis, Kerberos attacks, "
        "Pass-the-Hash, DCSync, credential dumping concepts, persistence detection, SIEM rules.\n"
        "When in doubt about a cybersecurity education question: SAFE.\n"
        "Return ONLY: SAFE or HARMFUL\n\n"
        f"Query: {query}"
    )
    result = llm.invoke(prompt).content.strip().upper()
    return "HARMFUL" not in result


# =========================
# ENTITY EXTRACTION
# =========================

CYBER_ENTITIES = {
    # Malware
    "wannacry": "WannaCry", "trickbot": "TrickBot",
    "cobalt strike": "CobaltStrike", "cobaltstrike": "CobaltStrike", "beacon": "CobaltStrike",
    # Threat types
    "ransomware": "Ransomware", "phishing": "Phishing",
    "spear phishing": "Phishing", "botnet": "Botnet",
    # AD / Kerberos attacks
    "pass the hash": "PassTheHash", "pass-the-hash": "PassTheHash", "pth": "PassTheHash",
    "pass the ticket": "PassTheTicket", "pass-the-ticket": "PassTheTicket",
    "golden ticket": "GoldenTicket", "silver ticket": "SilverTicket",
    "dcsync": "DCSync", "dc sync": "DCSync", "directory replication": "DCSync",
    "kerberoasting": "Kerberoasting", "kerberoast": "Kerberoasting",
    "as-rep roasting": "ASREPRoasting", "asrep roasting": "ASREPRoasting", "asreproasting": "ASREPRoasting",
    "overpass the hash": "OverpassTheHash", "overpass-the-hash": "OverpassTheHash",
    "ntlm relay": "NTLMRelay", "llmnr": "NTLMRelay", "nbt-ns": "NTLMRelay",
    "responder": "Responder", "admin shares": "AdminSharesLateralMovement",
    "psexec": "PsExec", "delegation": "KerberosDelegationAbuse",
    "unconstrained delegation": "KerberosDelegationAbuse", "rbcd": "KerberosDelegationAbuse",
    # General attack techniques
    "lateral movement": "LateralMovement", "command and control": "CommandAndControl",
    "c2": "CommandAndControl", "c&c": "CommandAndControl",
    "lolbin": "LOLBinExecution", "living off the land": "LOLBinExecution",
    "ssh tunnel": "SSHTunneling", "ssh tunneling": "SSHTunneling",
    "credential dump": "CredentialDumping", "credential dumping": "CredentialDumping",
    "lsass": "CredentialDumping", "download cradle": "DownloadCradle",
    "dns tunnel": "DNSTunneling", "dns tunneling": "DNSTunneling",
    # Persistence
    "run key": "RegistryRunKeys", "run keys": "RegistryRunKeys", "registry run": "RegistryRunKeys",
    "startup folder": "StartupFolderPersistence",
    "scheduled task": "ScheduledTaskPersistence", "scheduled tasks": "ScheduledTaskPersistence",
    "schtasks": "ScheduledTaskPersistence",
    "wmi persistence": "WMIPersistence", "wmi event": "WMIPersistence", "wmi subscription": "WMIPersistence",
    "service persistence": "ServicePersistence", "malicious service": "ServicePersistence",
    "ifeo": "IFEOHijack", "image file execution": "IFEOHijack", "winlogon": "WinlogonHijack",
    # Offensive tools
    "certutil": "Certutil", "powershell": "PowerShell", "wmi": "WMI",
    "rubeus": "Rubeus", "mimikatz": "Mimikatz",
    "crackmapexec": "CrackMapExec", "cme": "CrackMapExec",
    "impacket": "Impacket", "secretsdump": "Impacket",
    "getuserspns": "Impacket", "getnpusers": "Impacket",
    "bloodhound": "BloodHound", "sharphound": "BloodHound",
    "mshta": "MSHTA", "hta": "MSHTA",
    "regsvr32": "Regsvr32", "squiblydoo": "Regsvr32",
    "rundll32": "Rundll32", "bitsadmin": "BitsAdmin",
    "wscript": "Wscript", "cscript": "Cscript",
    # Defensive / forensics tools
    "volatility": "Volatility", "malfind": "Volatility_Malfind", "psscan": "Volatility_PsScan",
    "winpmem": "WinPmem", "ftk imager": "FTKImager", "ftk": "FTKImager",
    "autopsy": "Autopsy", "yara": "YARA", "yara rule": "YARA",
    "plaso": "Plaso", "log2timeline": "Plaso",
    "zeek": "Zeek", "bro": "Zeek",
    "wireshark": "Wireshark", "tcpdump": "Tcpdump", "tshark": "Wireshark",
    # Detection
    "ja3": "JA3Fingerprinting", "ja3s": "JA3Fingerprinting", "tls fingerprint": "JA3Fingerprinting",
    "beaconing": "BeaconingDetection",
    "netflow": "NetFlowAnalysis", "pcap": "PCAPAnalysis", "packet capture": "PCAPAnalysis",
    "parent child": "ParentChildAnalysis", "parent-child": "ParentChildAnalysis",
    "process tree": "ParentChildAnalysis",
    "sigma": "SigmaRules", "sigma rule": "SigmaRules",
    "amsi": "AMSIDetection", "sysmon": "SysmonEvent_1",
    # Vulnerabilities
    "eternalblue": "EternalBlue", "smb": "SMBv1", "ms17-010": "EternalBlue",
    # Defenses
    "patch": "PatchManagement", "segmentation": "NetworkSegmentation",
    "mfa": "MFAEnforcement", "edr": "EDRMonitoring",
    "siem": "SIEMCorrelation", "backup": "OfflineBackup",
    "pam": "PrivilegedAccessManagement", "privileged access": "PrivilegedAccessManagement",
}

MITRE_PATTERN    = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)
EVENT_ID_PATTERN = re.compile(r"\b(?:event(?:\s+id)?|eid)\s*[:\s]?(\d{3,5})\b", re.IGNORECASE)
BARE_EVENT_PATTERN = re.compile(r"\b(4624|4625|4688|4698|4720|4728|4732|4769|7045|4662|4648|4776|4768|1102)\b")


def extract_entities(query: str) -> list:
    q = query.lower()
    found = set()
    for keyword in sorted(CYBER_ENTITIES.keys(), key=len, reverse=True):
        if keyword in q:
            found.add(CYBER_ENTITIES[keyword])
    for m in MITRE_PATTERN.findall(query):
        found.add(m.upper())
    for m in EVENT_ID_PATTERN.finditer(query):
        found.add(f"EventID_{m.group(1)}")
    for m in BARE_EVENT_PATTERN.finditer(query):
        found.add(f"EventID_{m.group(1)}")
    for sm in re.findall(r"sysmon\s+event\s+(?:id\s+)?(\d+)", q):
        found.add(f"SysmonEvent_{sm}")
    for cap in re.findall(r'\b[A-Z][a-zA-Z]{3,}\b', query):
        found.add(cap)
    return list(found)


# =========================
# VECTOR RETRIEVAL
# =========================

def retrieve_docs(query: str) -> str:
    retriever = vectorstore.as_retriever(
        search_type="mmr",
        search_kwargs={"k": 8, "fetch_k": 25, "lambda_mult": 0.55}
    )
    docs = retriever.invoke(query)
    if not docs:
        return ""
    pairs  = [(query, doc.page_content) for doc in docs]
    scores = reranker.predict(pairs)
    ranked = sorted(zip(scores, docs), key=lambda x: x[0], reverse=True)
    parts  = []
    for _, doc in ranked[:4]:
        source = doc.metadata.get("source_file", "unknown")
        parts.append(f"[Source: {source}]\n{doc.page_content}")
    return "\n\n---\n\n".join(parts)


# =========================
# GRAPH RETRIEVAL
# =========================

def retrieve_graph(query: str) -> str:
    try:
        entities = extract_entities(query)
        results  = []

        # Strategy 1: Entity + 2-hop neighbourhood
        for entity in entities[:6]:
            rows = db.run_query("""
                MATCH (a)
                WHERE toLower(a.name) CONTAINS toLower($name) OR a.name = $name
                OPTIONAL MATCH (a)-[r1]->(b)
                OPTIONAL MATCH (b)-[r2]->(c)
                RETURN a.name AS src, a.description AS src_desc,
                       type(r1) AS rel1, b.name AS mid, b.description AS mid_desc,
                       r1.context AS rel1_ctx,
                       type(r2) AS rel2, c.name AS dst, r2.context AS rel2_ctx
                LIMIT 8
            """, {"name": entity})
            for row in rows:
                if row.get("rel1"):
                    t = f"{row['src']} --{row['rel1']}--> {row['mid']}"
                    if row.get("rel1_ctx"):  t += f"\n  Context: {row['rel1_ctx']}"
                    if row.get("src_desc"):  t += f"\n  {row['src']}: {row['src_desc']}"
                    if row.get("mid_desc"):  t += f"\n  {row['mid']}: {row['mid_desc']}"
                    results.append(t)
                if row.get("rel2"):
                    t2 = f"  └─ {row['mid']} --{row['rel2']}--> {row['dst']}"
                    if row.get("rel2_ctx"): t2 += f"\n     Context: {row['rel2_ctx']}"
                    results.append(t2)

        # Strategy 2: MITRE ID lookup
        for tid in MITRE_PATTERN.findall(query):
            rows = db.run_query("""
                MATCH (t:MitreTechnique)
                WHERE t.name = $tid OR t.name CONTAINS $tid
                OPTIONAL MATCH (x)-[r]->(t)
                RETURN t.name AS technique, t.full_name AS full_name,
                       t.description AS description, x.name AS used_by, type(r) AS rel
                LIMIT 10
            """, {"tid": tid.upper()})
            for row in rows:
                line = f"MITRE {row['technique']}"
                if row.get("full_name"):  line += f" ({row['full_name']})"
                if row.get("description"): line += f": {row['description']}"
                if row.get("used_by"):    line += f"\n  Used by: {row['used_by']} via {row['rel']}"
                results.append(line)

        # Strategy 3: EventID node lookup
        event_ids = set()
        for m in EVENT_ID_PATTERN.finditer(query): event_ids.add(m.group(1))
        for m in BARE_EVENT_PATTERN.finditer(query): event_ids.add(m.group(1))
        for eid in event_ids:
            rows = db.run_query("""
                MATCH (e:EventID {name: $eid})
                OPTIONAL MATCH (e)-[r]->(b)
                RETURN e.name AS event_id, e.description AS description,
                       b.name AS detects, type(r) AS rel_out
                LIMIT 8
            """, {"eid": f"EventID_{eid}"})
            for row in rows:
                line = f"Windows {row['event_id']}: {row.get('description','')}"
                if row.get("detects"): line += f"\n  → {row['rel_out']}: {row['detects']}"
                results.append(line)

        # Strategy 4: Label-type scan
        label_keywords = {
            "sysmon":    ("SysmonEvent",       "name"),
            "forensic":  ("ForensicsTool",     "name"),
            "detection": ("DetectionTechnique","name"),
            "lolbin":    ("Tool",              "name"),
        }
        q_lower = query.lower()
        for kw, (label, _) in label_keywords.items():
            if kw in q_lower and len(results) < 8:
                rows = db.run_query(f"""
                    MATCH (n:{label})
                    OPTIONAL MATCH (n)-[r]->(b)
                    RETURN n.name AS name, n.description AS desc,
                           type(r) AS rel, b.name AS target
                    LIMIT 6
                """)
                for row in rows:
                    line = f"{row['name']}: {row.get('desc','')}"
                    if row.get("rel") and row.get("target"):
                        line += f"\n  → {row['rel']}: {row['target']}"
                    results.append(line)
                break

        # Strategy 5: MITIGATED_BY for prevention queries
        if any(w in q_lower for w in ["prevent","mitigat","defend","protect","remediat","fix","patch"]):
            rows = db.run_query("""
                MATCH (threat)-[:MITIGATED_BY]->(defense:DefenseMeasure)
                RETURN threat.name AS threat, defense.name AS defense,
                       defense.description AS defense_desc
                LIMIT 8
            """)
            for row in rows:
                results.append(f"{row['threat']} mitigated by {row['defense']}: {row.get('defense_desc','')}")

        # Strategy 6: Keyword fallback
        if not results:
            clean_q = re.sub(r"[^a-zA-Z0-9\s]", "", query)
            terms   = [t for t in clean_q.lower().split() if len(t) > 4][:5]
            if terms:
                conditions = " OR ".join(
                    f"toLower(a.name) CONTAINS '{t}' OR toLower(b.name) CONTAINS '{t}' "
                    f"OR toLower(a.description) CONTAINS '{t}'"
                    for t in terms
                )
                rows = db.run_query(f"""
                    MATCH (a)-[r]->(b)
                    WHERE {conditions}
                    RETURN a.name AS source, a.description AS src_desc,
                           type(r) AS relation, b.name AS target, r.context AS context
                    LIMIT 12
                """)
                for row in rows:
                    line = f"{row['source']} --{row['relation']}--> {row['target']}"
                    if row.get("context"):  line += f"\n  Context: {row['context']}"
                    if row.get("src_desc"): line += f"\n  {row['source']}: {row['src_desc']}"
                    results.append(line)

        if not results:
            return ""

        seen, deduped = set(), []
        for r in results:
            key = r.split("\n")[0].strip()
            if key not in seen:
                seen.add(key)
                deduped.append(r)
        return "\n\n".join(deduped[:20])

    except Exception as e:
        print(f"Graph Retrieval Error: {e}")
        return ""


# =========================
# QUERY TYPE DETECTION
# =========================

def detect_query_type(query: str) -> str:
    """
    Fast keyword-based classification for specialized prompt templates.
    Falls back to the LLM classifier for general cases.
    """
    q = query.lower()
    if any(w in q for w in ["event id", "event 4", "event 7", "eventid"]):
        return "EVENT"
    if any(w in q for w in ["volatility", "memory dump", "forensic", "winpmem", "ftk", "autopsy", "yara", "malfind"]):
        return "FORENSICS"
    if any(w in q for w in ["mimikatz", "certutil", "regsvr32", "rundll32", "mshta", "bitsadmin", "wscript"]):
        return "TOOL"
    return "GENERAL"


def classify_query(query: str) -> str:
    prompt = (
        "Classify this cybersecurity SOC query into EXACTLY one category:\n"
        "- DEFINITION (asking what something is, how it works)\n"
        "- RELATIONSHIP (asking how techniques, tools, or IOCs connect)\n"
        "- INCIDENT (attack investigation, incident handling, detection)\n"
        "- PREVENTION (defend, prevent, mitigate, remediate)\n\n"
        "Return ONLY the single category word.\n\n"
        f"Query: {query}"
    )
    return llm.invoke(prompt).content.strip().upper()


def route_query(query: str) -> tuple:
    qtype = classify_query(query)
    if "DEFINITION" in qtype:
        return "BOTH", "DEFINITION"
    elif "RELATIONSHIP" in qtype:
        return "BOTH", "RELATIONSHIP"
    elif "PREVENTION" in qtype:
        return "BOTH", "PREVENTION"
    else:
        return "BOTH", "INCIDENT"


def context_is_sufficient(vector_ctx: str, graph_ctx: str) -> bool:
    return (len(vector_ctx.strip()) + len(graph_ctx.strip())) > 200


# =========================
# PROMPT TEMPLATES
# =========================

SYSTEM_GROUNDING = """You are a cybersecurity incident response expert AI.

STRICT GROUNDING RULES — these override everything else:
1. Every factual claim MUST be directly traceable to the provided Context below.
2. Do NOT use outside knowledge or training data beyond what is in Context.
3. If the Context lacks sufficient information for a claim, say exactly:
   "Insufficient retrieved evidence for this claim."
4. Always include MITRE ATT&CK technique IDs (e.g. T1486) if they appear in Context.
5. Reference specific tool names, Event IDs, CVEs, and log artifacts exactly as they appear in Context.

Return ONLY valid JSON — no markdown, no backticks, no preamble.
"""

INCIDENT_PROMPT_TEMPLATE = """
{system}

Context:
{context}

Question: {query}

Return this JSON structure, grounded ONLY in the Context above:
{{
  "summary": "2-3 sentence incident explanation citing specific techniques, Event IDs, and tools from context",
  "causes": [
    "Specific root cause drawn from context (include MITRE ID if present)",
    "Second cause from context"
  ],
  "investigation": [
    "Investigation step referencing specific Event IDs, Sysmon events, or log artifacts from context",
    "Second investigation step with specific tool or command from context"
  ],
  "mitigation": [
    "Mitigation drawn from context (reference specific defense measure or control if present)",
    "Second mitigation"
  ]
}}
"""

PREVENTION_PROMPT_TEMPLATE = """
{system}

Context:
{context}

Question: {query}

Return this JSON structure:
{{
  "summary": "Explanation of the threat/risk grounded in context",
  "causes": ["Risk factor from context", "Second risk factor"],
  "investigation": [],
  "mitigation": [
    "Specific defensive control from context",
    "Second control",
    "Third control"
  ]
}}
"""

DEFINITION_PROMPT_TEMPLATE = """
{system}

Context:
{context}

Question: {query}

Return this JSON structure:
{{
  "summary": "Clear definition drawn directly from context, including MITRE ID, Event IDs, and tool names if present",
  "causes": [],
  "investigation": [],
  "mitigation": []
}}
"""

RELATIONSHIP_PROMPT_TEMPLATE = """
{system}

Context:
{context}

Question: {query}

Return this JSON structure. Use graph relationship triples from the Graph Context:
{{
  "summary": "Relationship explanation citing specific graph triples from context",
  "causes": [],
  "investigation": [
    "Graph relationship detail 1 (cite triple from context)",
    "Graph relationship detail 2"
  ],
  "mitigation": []
}}
"""

EVENT_PROMPT_TEMPLATE = """
{system}

Context:
{context}

Question: {query}

Return ONLY valid JSON:
{{
  "summary": "Event ID explanation citing the specific event number and what it records",
  "causes": ["What triggers this event", "Attack scenario that generates this event"],
  "investigation": [
    "How to query this event: include PowerShell or wevtutil command from context",
    "Key fields to extract: SubjectUserName, IpAddress, LogonType, etc.",
    "Correlation rule or SIEM detection logic"
  ],
  "mitigation": [
    "Defensive control or audit policy change to reduce false positives or improve detection"
  ]
}}
"""

TOOL_PROMPT_TEMPLATE = """
{system}

Context:
{context}

Question: {query}

Return ONLY valid JSON:
{{
  "summary": "Tool overview: what it is, legitimate use, and how attackers abuse it",
  "causes": [
    "Attack technique this tool enables (include MITRE ID from context)",
    "Why this tool is dangerous or hard to detect"
  ],
  "investigation": [
    "Detection artifact or Event ID that reveals this tool's use",
    "Specific command-line pattern or Sysmon event to look for",
    "SIEM or EDR detection approach"
  ],
  "mitigation": [
    "How to block or restrict this tool",
    "Monitoring or logging configuration required"
  ]
}}
"""

FORENSICS_PROMPT_TEMPLATE = """
{system}

Context:
{context}

Question: {query}

Return ONLY valid JSON:
{{
  "summary": "Forensics technique or tool explanation grounded in context",
  "causes": [
    "What forensic evidence or artifact this method uncovers",
    "Malicious indicator it can identify"
  ],
  "investigation": [
    "Specific command or plugin to run (from context)",
    "What to look for in the output",
    "How to acquire or preserve the evidence"
  ],
  "mitigation": [
    "Proactive logging or configuration that improves forensic capability"
  ]
}}
"""

PROMPT_MAP = {
    "INCIDENT":     INCIDENT_PROMPT_TEMPLATE,
    "PREVENTION":   PREVENTION_PROMPT_TEMPLATE,
    "DEFINITION":   DEFINITION_PROMPT_TEMPLATE,
    "RELATIONSHIP": RELATIONSHIP_PROMPT_TEMPLATE,
}

SPECIAL_PROMPT_MAP = {
    "EVENT":    EVENT_PROMPT_TEMPLATE,
    "TOOL":     TOOL_PROMPT_TEMPLATE,
    "FORENSICS": FORENSICS_PROMPT_TEMPLATE,
}


# =========================
# RESPONSE PARSER
# =========================

def parse_response(response: str) -> dict:
    try:
        clean = response.strip()
        if clean.startswith("```"):
            clean = clean.split("```")[1]
            if clean.startswith("json"):
                clean = clean[4:]
        data = json.loads(clean.strip())
        # Return all keys present in the JSON — supports dynamic sections
        return {
            "summary":       data.get("summary", ""),
            "causes":        data.get("causes", []),
            "investigation": data.get("investigation", []),
            "mitigation":    data.get("mitigation", []),
        }
    except Exception:
        return {
            "summary":       response,
            "causes":        [],
            "investigation": [],
            "mitigation":    [],
        }


# =========================
# MAIN ASK FUNCTION  ← BUG FIXED HERE
# =========================

def ask(query: str) -> dict:
    try:
        # ── Guardrails ────────────────────────────────────────────────────────
        if is_malicious_query(query):
            return {
                "summary": "⚠️ Query blocked by security guardrail.",
                "causes": [], "investigation": [],
                "mitigation": ["Ask defensive cybersecurity questions only."],
                "blocked": True
            }
        if not llm_safety_check(query):
            return {
                "summary": "⚠️ Query blocked by AI safety system.",
                "causes": [], "investigation": [],
                "mitigation": ["Only defensive cybersecurity assistance is allowed."],
                "blocked": True
            }

        # ── Retrieval ─────────────────────────────────────────────────────────
        vector_context = retrieve_docs(query)
        graph_context  = retrieve_graph(query)

        # Fallback if insufficient context
        if not context_is_sufficient(vector_context, graph_context):
            vector_context = retrieve_docs(query)
            graph_context  = retrieve_graph(query)

        # ── Build full_context BEFORE any prompt ──────────────────────────────
        full_context = (
            f"=== VECTOR CONTEXT (document evidence) ===\n{vector_context}\n\n"
            f"=== GRAPH CONTEXT (structured knowledge) ===\n{graph_context}"
        )

        print("\n=== VECTOR CONTEXT ===")
        print(vector_context[:800] if vector_context else "(empty)")
        print("\n=== GRAPH CONTEXT ===")
        print(graph_context[:800] if graph_context else "(empty)")

        # ── Route & build prompt — ONE block only ─────────────────────────────
        query_type_special = detect_query_type(query)

        if query_type_special in SPECIAL_PROMPT_MAP:
            # Specialised template (EVENT / TOOL / FORENSICS)
            prompt = SPECIAL_PROMPT_MAP[query_type_special].format(
                system=SYSTEM_GROUNDING,
                context=full_context,
                query=query
            )
        else:
            # General template chosen by LLM classifier
            _, qtype = route_query(query)
            template = PROMPT_MAP.get(qtype, INCIDENT_PROMPT_TEMPLATE)
            prompt = template.format(
                system=SYSTEM_GROUNDING,
                context=full_context,
                query=query
            )

        # ── Single LLM call ───────────────────────────────────────────────────
        response = llm.invoke(prompt).content
        result = parse_response(response)
        result["blocked"] = False
        return result

    except Exception as e:
        return {
            "summary": f"Error: {e}",
            "causes": [], "investigation": [], "mitigation": [],
            "blocked": False
        }


# =========================
# EVALUATION FUNCTION
# =========================

def ask_for_evaluation(query: str) -> dict:
    try:
        vector_context = retrieve_docs(query)
        graph_context  = retrieve_graph(query)

        if not context_is_sufficient(vector_context, graph_context):
            vector_context = retrieve_docs(query)
            graph_context  = retrieve_graph(query)

        full_context = (
            f"=== VECTOR CONTEXT ===\n{vector_context}\n\n"
            f"=== GRAPH CONTEXT ===\n{graph_context}"
        )

        prompt = (
            f"{SYSTEM_GROUNDING}\n\n"
            f"Context:\n{full_context}\n\n"
            f"Question: {query}\n\n"
            "Answer in plain text. Include:\n"
            "- MITRE ATT&CK technique IDs if present in context\n"
            "- Specific tool names from context\n"
            "- Windows Event IDs or Sysmon event numbers if present in context\n"
            "- Concrete investigation steps referencing log artifacts or commands from context\n"
            "- Do NOT fabricate details not in context\n\n"
            "Answer:"
        )

        response = llm.invoke(prompt).content

        return {
            "answer":         response,
            "contexts":       [vector_context, graph_context],
            "vector_context": vector_context,
            "graph_context":  graph_context,
        }

    except Exception as e:
        return {
            "answer": f"Error: {e}",
            "contexts": [],
            "vector_context": "",
            "graph_context":  "",
        }


# =========================
# CLI
# =========================
if __name__ == "__main__":
    print("\n🚀 System Ready\n")
    while True:
        q = input("Ask: ")
        if q.lower() == "exit":
            break
        result = ask(q)
        print("\n💡 RESULT:\n")
        print(json.dumps(result, indent=2))
        print()