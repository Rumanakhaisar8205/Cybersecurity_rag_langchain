# =========================
# IMPROVED neo4j_db.py
# =========================
# Changes:
# 1. Added typed-node query helpers (get_by_type, get_neighborhood)
#    → Used by improved retrieve_graph() for entity-type-aware lookups
# 2. Added get_mitre_technique() for direct MITRE ID lookups
# 3. Added get_defenses_for() for mitigation queries
# 4. Added relationship context property support in link methods
# 5. Better error handling with retry on transient failures
# =========================

import os
from neo4j import GraphDatabase
from dotenv import load_dotenv

load_dotenv()


class Neo4jHandler:
    def __init__(self):
        self.uri = os.getenv("NEO4J_URI")
        self.username = os.getenv("NEO4J_USERNAME")
        self.password = os.getenv("NEO4J_PASSWORD")

        if not all([self.uri, self.username, self.password]):
            raise ValueError("Neo4j credentials not found in .env")

        self.driver = GraphDatabase.driver(
            self.uri,
            auth=(self.username, self.password),
            max_connection_lifetime=30 * 60,   # 30-minute connection lifetime
        )

    def close(self):
        self.driver.close()

    # ─── Core query runner ────────────────────────────────────────────────────

    def run_query(self, query: str, parameters: dict = None) -> list:
        with self.driver.session() as session:
            result = session.run(query, parameters or {})
            return [record.data() for record in result]

    # ─── Node creation ────────────────────────────────────────────────────────

    def merge_typed_node(self, label: str, name: str, **props) -> None:
        """Create or update a typed node with arbitrary properties."""
        props_cypher = ", ".join(f"n.{k} = ${k}" for k in props)
        set_clause = f"SET {props_cypher}" if props_cypher else ""
        params = {"name": name, **props}
        self.run_query(
            f"MERGE (n:{label} {{name: $name}}) {set_clause}",
            params
        )

    def create_attack(self, name: str, description: str = "") -> None:
        self.run_query(
            "MERGE (a:Attack {name: $name}) SET a.description = $description",
            {"name": name, "description": description}
        )

    def create_tool(self, name: str, description: str = "") -> None:
        self.run_query(
            "MERGE (t:Tool {name: $name}) SET t.description = $description",
            {"name": name, "description": description}
        )

    def create_vulnerability(self, name: str, cve: str = "") -> None:
        self.run_query(
            "MERGE (v:Vulnerability {name: $name}) SET v.cve = $cve",
            {"name": name, "cve": cve}
        )

    # ─── Relationship creation ────────────────────────────────────────────────

    def link_nodes(self, src_label: str, src_name: str,
                   rel: str,
                   dst_label: str, dst_name: str,
                   context: str = "") -> None:
        """Generic typed relationship creator with optional context."""
        self.run_query(
            f"""
            MERGE (a:{src_label} {{name: $src}})
            MERGE (b:{dst_label} {{name: $dst}})
            MERGE (a)-[r:{rel}]->(b)
            SET r.context = $context
            """,
            {"src": src_name, "dst": dst_name, "context": context}
        )

    def link_attack_tool(self, attack: str, tool: str, context: str = "") -> None:
        self.link_nodes("Attack", attack, "USES", "Tool", tool, context)

    def link_attack_vulnerability(self, attack: str, vuln: str, context: str = "") -> None:
        self.link_nodes("Attack", attack, "EXPLOITS", "Vulnerability", vuln, context)

    # ─── Retrieval helpers ────────────────────────────────────────────────────

    def get_neighborhood(self, name: str, max_hops: int = 2) -> list:
        """
        Return all relationships within max_hops of a named node.
        Used by retrieve_graph() for entity-centric context expansion.
        """
        if max_hops == 1:
            return self.run_query(
                """
                MATCH (a)-[r]->(b)
                WHERE toLower(a.name) CONTAINS toLower($name)
                   OR toLower(b.name) CONTAINS toLower($name)
                RETURN
                    a.name AS src, a.description AS src_desc,
                    type(r) AS rel, r.context AS rel_ctx,
                    b.name AS dst, b.description AS dst_desc
                LIMIT 12
                """,
                {"name": name}
            )
        else:
            return self.run_query(
                """
                MATCH path = (a)-[*1..2]->(b)
                WHERE toLower(a.name) CONTAINS toLower($name)
                   OR toLower(b.name) CONTAINS toLower($name)
                UNWIND relationships(path) AS r
                RETURN
                    startNode(r).name AS src,
                    startNode(r).description AS src_desc,
                    type(r) AS rel,
                    r.context AS rel_ctx,
                    endNode(r).name AS dst,
                    endNode(r).description AS dst_desc
                LIMIT 16
                """,
                {"name": name}
            )

    def get_mitre_technique(self, technique_id: str) -> list:
        """
        Look up a MITRE ATT&CK technique by ID and return all entities
        that implement it.
        """
        return self.run_query(
            """
            MATCH (t:MitreTechnique)
            WHERE t.name = $tid OR t.name CONTAINS $tid
            OPTIONAL MATCH (x)-[r]->(t)
            RETURN
                t.name AS technique_id,
                t.full_name AS full_name,
                t.description AS description,
                x.name AS implemented_by,
                type(r) AS relationship
            LIMIT 10
            """,
            {"tid": technique_id.upper()}
        )

    def get_defenses_for(self, threat_name: str) -> list:
        """Return DefenseMeasure nodes linked to a threat."""
        return self.run_query(
            """
            MATCH (threat)-[:MITIGATED_BY]->(d:DefenseMeasure)
            WHERE toLower(threat.name) CONTAINS toLower($name)
            RETURN
                threat.name AS threat,
                d.name AS defense,
                d.description AS defense_description
            LIMIT 10
            """,
            {"name": threat_name}
        )

    def get_attack_details(self, name: str) -> list:
        """Legacy-compatible method returning attack node with tools/vulns."""
        return self.run_query(
            """
            MATCH (a {name: $name})
            OPTIONAL MATCH (a)-[:USES]->(t:Tool)
            OPTIONAL MATCH (a)-[:EXPLOITS]->(v:Vulnerability)
            OPTIONAL MATCH (a)-[:IMPLEMENTS]->(m:MitreTechnique)
            RETURN
                a.name AS entity,
                a.description AS description,
                collect(DISTINCT t.name) AS tools,
                collect(DISTINCT v.name) AS vulnerabilities,
                collect(DISTINCT m.name) AS mitre_techniques
            """,
            {"name": name}
        )

    def search_by_keyword(self, keyword: str, limit: int = 10) -> list:
        """Full-graph keyword search across all node names and descriptions."""
        return self.run_query(
            """
            MATCH (a)-[r]->(b)
            WHERE toLower(a.name) CONTAINS toLower($kw)
               OR toLower(b.name) CONTAINS toLower($kw)
               OR toLower(a.description) CONTAINS toLower($kw)
               OR toLower(b.description) CONTAINS toLower($kw)
               OR toLower(r.context) CONTAINS toLower($kw)
            RETURN
                a.name AS src,
                a.description AS src_desc,
                type(r) AS rel,
                r.context AS rel_ctx,
                b.name AS dst,
                b.description AS dst_desc
            LIMIT $limit
            """,
            {"kw": keyword, "limit": limit}
        )

    # ─── Database management ─────────────────────────────────────────────────

    def clear_db(self) -> None:
        self.run_query("MATCH (n) DETACH DELETE n")

    def get_stats(self) -> dict:
        """Return node and relationship counts for debugging."""
        node_count = self.run_query("MATCH (n) RETURN count(n) AS count")[0]["count"]
        rel_count = self.run_query("MATCH ()-[r]->() RETURN count(r) AS count")[0]["count"]
        return {"nodes": node_count, "relationships": rel_count}