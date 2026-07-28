"""
dfnetx_core/storage/evidence_graph_store.py

EvidenceGraphService — Persists and queries causal graph nodes and edges in events.db.
Reuses and integrates with EvidenceGraph (dfnetx_core/investigation_engine/evidence/evidence_graph.py).
"""
import json
import uuid
import hashlib
import logging
from typing import Optional, List, Dict
from dfnetx_core.storage.event_store import get_event_store
from dfnetx_core.investigation_engine.evidence.evidence_graph import EvidenceGraph

logger = logging.getLogger("dfnetx.evidence_graph_store")

class EvidenceGraphService:
    def __init__(self, event_store=None):
        self.event_store = event_store or get_event_store()
        self.builder = EvidenceGraph()

    def build_and_persist(self, source_ip: str, threat_findings: list, incident_id: str = None) -> dict:
        """
        Invokes existing EvidenceGraph builder and persists output nodes/edges to SQLite.
        """
        graph_dict = self.builder.build(source_ip, threat_findings, incident_id=incident_id)
        nodes = graph_dict.get("nodes", [])
        edges = graph_dict.get("edges", [])

        self.persist_nodes(nodes)
        self.persist_edges(edges)

        return graph_dict

    def persist_nodes(self, nodes: List[dict]):
        conn = self.event_store._connect()
        try:
            for node in nodes:
                node_id = str(node.get("id"))
                node_type = str(node.get("type", "unknown"))
                payload_str = json.dumps(node)
                node_hash = hashlib.sha256(payload_str.encode("utf-8")).hexdigest()

                conn.execute("""
                    INSERT INTO evidence_nodes (node_id, node_type, ref_id, node_hash, payload_json)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(node_id) DO UPDATE SET
                        node_hash = excluded.node_hash,
                        payload_json = excluded.payload_json
                """, (node_id, node_type, node_id, node_hash, payload_str))
            conn.commit()
        except Exception as e:
            logger.error("[EvidenceGraphService] Failed to persist nodes: %s", e)
        finally:
            conn.close()

    def persist_edges(self, edges: List[dict]):
        conn = self.event_store._connect()
        try:
            for edge in edges:
                parent_id = str(edge.get("from"))
                child_id = str(edge.get("to"))
                relation = str(edge.get("label", "linked"))
                edge_id = f"edge-{parent_id}-{child_id}"

                conn.execute("""
                    INSERT INTO evidence_edges (edge_id, parent_node_id, child_node_id, relation_type)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(edge_id) DO UPDATE SET
                        relation_type = excluded.relation_type
                """, (edge_id, parent_id, child_id, relation))
            conn.commit()
        except Exception as e:
            logger.error("[EvidenceGraphService] Failed to persist edges: %s", e)
        finally:
            conn.close()

    def get_subgraph(self, root_node_id: str, depth: int = 3) -> dict:
        """Query persistent lineage nodes and edges starting from root_node_id."""
        conn = self.event_store._connect()
        try:
            nodes_map = {}
            edges_list = []
            queue = [root_node_id]
            visited = set()

            current_depth = 0
            while queue and current_depth < depth:
                next_queue = []
                for node_id in queue:
                    if node_id in visited:
                        continue
                    visited.add(node_id)

                    # Fetch node
                    row = conn.execute("SELECT * FROM evidence_nodes WHERE node_id = ?", (node_id,)).fetchone()
                    if row:
                        try:
                            payload = json.loads(row["payload_json"])
                        except Exception:
                            payload = {"id": node_id, "type": row["node_type"]}
                        payload["node_hash"] = row["node_hash"]
                        nodes_map[node_id] = payload

                    # Fetch outgoing edges
                    edge_rows = conn.execute("SELECT * FROM evidence_edges WHERE parent_node_id = ?", (node_id,)).fetchall()
                    for er in edge_rows:
                        child = er["child_node_id"]
                        edges_list.append({
                            "from": er["parent_node_id"],
                            "to": child,
                            "label": er["relation_type"]
                        })
                        if child not in visited:
                            next_queue.append(child)
                queue = next_queue
                current_depth += 1

            return {
                "nodes": list(nodes_map.values()),
                "edges": edges_list
            }
        finally:
            conn.close()

    def validate_subgraph_integrity(self, node_ids: Optional[List[str]] = None) -> dict:
        """Validate stored evidence node hashes against persisted payloads."""
        conn = self.event_store._connect()
        try:
            if node_ids is None:
                rows = conn.execute("SELECT node_id, node_hash, payload_json FROM evidence_nodes").fetchall()
            else:
                rows = conn.execute(
                    f"SELECT node_id, node_hash, payload_json FROM evidence_nodes WHERE node_id IN ({','.join(['?']*len(node_ids))})",
                    tuple(node_ids)
                ).fetchall()
            invalid = []
            for row in rows:
                try:
                    digest = hashlib.sha256(row["payload_json"].encode("utf-8")).hexdigest()
                    if digest != row["node_hash"]:
                        invalid.append(row["node_id"])
                except Exception:
                    invalid.append(row["node_id"])
            return {
                "valid": len(invalid) == 0,
                "invalid_nodes": invalid,
                "checked": len(rows)
            }
        except Exception as e:
            logger.error("[EvidenceGraphService] Integrity validation failed: %s", e)
            return {"valid": False, "invalid_nodes": [], "checked": 0}
        finally:
            conn.close()
