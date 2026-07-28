# DfNetX V10 — Queue & Buffer Architecture

This document describes all queue types, data boundaries, broker patterns, and serialization methods utilized across the DfNetX platform.

---

## 1. Queue Configuration & Mapping Matrix

| Queue Instance Name | Subsystem / Class | Queue Type | Backing Storage | Maximum Bound | Data Serialization |
|---|---|---|---|---|---|
| **EventBus Queue** | `EventPublisher` / `Subscriber` | Broker Queue | SQLite database file (`events` table) | Unlimited (Disk capacity) | JSON string (`json.dumps` payload) |
| **`self.playbook_queue`** | `SOAREngine` | Worker Queue | Python In-memory `queue.Queue` | Unbounded | In-memory python dictionary |
| **`self.job_queue`** | `InvestigationStudioEngine` | Worker Queue | Python In-memory `queue.Queue` | Unbounded | In-memory python dictionary |
| **`_learning_queue`** | `OnlineLearningWorker` | Worker Queue | Python In-memory `queue.Queue` | 5,000 items | In-memory python dictionary |

---

## 2. Queue Broker Execution Mechanics

### A. EventBus SQLite Broker Queue
- **Enqueue Operation**:
  - Code: `EventPublisher.publish(topic, message)`
  - Function: Executes `INSERT INTO events (topic, payload) VALUES (?, ?)` inside `dfnetx_core/event_bus/bus.py`.
- **Dequeue Operation**:
  - Code: `EventSubscriber.subscribe(topic, callback)`
  - Function: Background thread loops every 0.2 seconds and queries `SELECT id, payload FROM events WHERE topic = ? AND id > ? ORDER BY id ASC`. The callback processes the deserialized JSON object via `json.loads()`.

### B. SOAR Playbook Queue
- **Enqueue Operation**:
  - Code: `SOAREngine.trigger_playbook(playbook_name, context)`
  - Function: Adds task dictionary `{"playbook": playbook_name, "context": context, "queued_at": time.time()}` to `self.playbook_queue.put(task)`.
- **Dequeue Operation**:
  - Code: `SOAREngine._worker_loop()`
  - Function: Background worker threads run `task = self.playbook_queue.get(timeout=2.0)`, parse `playbook_name`, and run remediation actions.

### C. Investigation Job Queue
- **Enqueue Operation**:
  - Code: `InvestigationStudioEngine.trigger_investigation(source_ip, incident_id, severity)`
  - Function: Adds job dictionary `{"source_ip": source_ip, "incident_id": incident_id, "policy": policy}` to `self.job_queue.put(job)`.
- **Dequeue Operation**:
  - Code: `InvestigationWorker._worker_loop()`
  - Function: Worker thread runs `task = self.q.get()`, extracts parameters, and calls `execute_policy_generation()`.

### D. MLEngine Feedback Queue
- **Enqueue Operation**:
  - Code: `MLEngine.feedback_loop(sample)`
  - Function: Adds training vector payload to `_learning_queue.put(sample)`.
- **Dequeue Operation**:
  - Code: `OnlineLearningWorker.run()`
  - Function: Worker thread polls `task = _learning_queue.get(timeout=2.0)` and triggers a training step.
