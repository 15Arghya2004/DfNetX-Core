# DfNetX V10 — API Execution & Failure Analysis

This document traces the request-response lifecycle of core API endpoints and identifies potential points of failure at each execution boundary.

---

## 1. Request Life-Cycle Trace: `/api/v1/dashboard/metrics`

The sequence below details the execution path of a dashboard metrics request:

```
[Browser Request]
       │
       ▼ (1. Browser to Nginx)
   [Nginx Proxy]
       │
       ▼ (2. Nginx to Uvicorn Socket)
   [FastAPI Core]
       │
       ▼ (3. FastAPI Routing lookup)
  [dashboard_routes.py]
       │
       ▼ (4. Router calls database wrapper)
   [EventStore]
       │
       ▼ (5. Store queries database file)
 [SQLite events.db]
       │
       ▼ (6. Return rows deserialized to python dict)
  [dashboard_routes.py]
       │
       ▼ (7. Serialized to JSON)
   [FastAPI Core]
       │
       ▼ (8. HTTP Response payload)
    [Browser]
```

---

## 2. Failure Analysis at Transition Boundaries

### Boundary 1: Browser to Nginx (Port 80)
* **Possible Failure**: Connection timeout or refused.
* **First Failure**: Browser fails to connect to the host port 80.
* **Downstream Failure**: Nginx does not receive request. Dashboard displays "Site Unreachable".
* **Recovery**: Verify Nginx container port mapping in `docker-compose.yml` (`80:80`) and ensure Nginx is running.
* **Evidence**: Mapped ports in compose file.

### Boundary 2: Nginx Proxy to Uvicorn Socket (Port 8000)
* **Possible Failure**: HTTP 502 Bad Gateway.
* **First Failure**: Nginx cannot reach the backend service container `dfnetx-core:8000`.
* **Downstream Failure**: Client receive 502 error; dashboard fails to load widgets.
* **Recovery**: Verify the `dfnetx-core` container is healthy and listening on port 8000.
* **Evidence**: Nginx upstream proxy configurations.

### Boundary 3: FastAPI Routing to `dashboard_routes.py`
* **Possible Failure**: HTTP 404 Not Found or HTTP 500 router crash.
* **First Failure**: The endpoint path is incorrect or the router module failed to load.
* **Downstream Failure**: FastAPI returns default 404 error page.
* **Recovery**: Verify the routing table registrations inside `main.py`.
* **Evidence**: `main.py` router import declarations.

### Boundary 4: Router calls `EventStore.get_metrics()`
* **Possible Failure**: Thread crash or `EventStore` unitialized.
* **First Failure**: `get_event_store()` returns `None` or raises pointer exception.
* **Downstream Failure**: The router catches the error and returns a mock/empty payload or crashes with HTTP 500.
* **Recovery**: Verify the database file exists and the store was instantiated correctly during lifespan.
* **Evidence**: Singleton initialization sequence.

### Boundary 5: Store queries SQLite `events.db` file
* **Possible Failure**: Database file is locked or corrupt.
* **First Failure**: `sqlite3.connect()` throws `sqlite3.DatabaseError` or write queries lock the tables.
* **Downstream Failure**: `EventStore` catches exception, logs `[EventStore] failed: database is locked`, and returns empty metrics.
* **Recovery**: Implement transactional retries or transition to WAL mode.
* **Evidence**: Exception log messages inside `event_store.py`.

### Boundary 6: Deserialized dictionary return to Router
* **Possible Failure**: Key mismatch or `KeyError` during mapping.
* **First Failure**: Database returns unexpected columns or `None` values, which Pydantic validation fails to process.
* **Downstream Failure**: FastAPI throws `ValidationError` and returns HTTP 422 Unprocessable Entity.
* **Recovery**: Align database migrations and schema definitions with Pydantic class properties.
* **Evidence**: Pydantic validations configured on routes.
