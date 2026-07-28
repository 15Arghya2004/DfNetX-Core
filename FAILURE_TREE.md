# DfNetX V10 — System Failure Tree Reference

This document maps out the failure trees for the ten critical operational domains of the DfNetX platform.

---

## 1. Boot Failure Tree
```
[Boot Failure Root]
   │
   ├── Unhandled import-time exception (e.g. soar_routes.py SOAREngine init) -> Blocker -> FastAPI process crashes
   ├── Invalid .env format (ValidationError) -> Settings loading fails -> Process crashes
   └── Missing write permissions on DATA_DIR -> SQLite cannot initialize DB files -> Process crashes
```

## 2. Runtime Failure Tree
```
[Runtime Failure Root]
   │
   ├── Thread crash in subscribers.py -> Event consumption stops -> Raw logs queue up in SQLite EventBus
   └── Out of Memory (OOM) -> Kernel terminates dfnetx-core container -> Entire backend goes offline
```

## 3. API Failure Tree
```
[API Failure Root]
   │
   ├── Typo exception (staatus_code in connector_routes.py) -> Client query triggers 500 TypeError crash
   ├── Missing singleton error (rule_tester in rule_routes.py) -> Endpoint /rules/test returns 503
   └── Authentication failure -> Invalid API Key -> All collector ingestions fail (returns 401)
```

## 4. Database Failure Tree
```
[Database Failure Root]
   │
   ├── sqlite3.OperationalError: database is locked -> Multi-threaded write contention blocks transaction
   └── SQLite corruption -> Disk full during write -> events.db file corrupted -> All dashboard queries fail
```

## 5. Thread Failure Tree
```
[Thread Failure Root]
   │
   ├── Observer thread crash -> Watchdog fails -> Rule files modification not hot-reloaded
   └── Online learning thread crash -> Model training stops -> Risk Scoring becomes static
```

## 6. EventBus Failure Tree
```
[EventBus Failure Root]
   │
   ├── events table corruption -> Publisher writes fail -> Core engines receive zero logs
   └── SQLite connection leak -> Subscribers open connections and never close -> Handles exhausted -> Process crash
```

## 7. Docker Failure Tree
```
[Docker Failure Root]
   │
   ├── Docker daemon unreachable -> docker-compose up fails -> Containers cannot spawn
   └── Container crash -> dvwa-db restarts -> dvwa app loses DB connection -> DVWA alert logs stop
```

## 8. Network Failure Tree
```
[Network Failure Tree]
   │
   ├── Bridge network IP conflict -> Collectors cannot reach http://dfnetx-core:8000 -> Log ingestion fails
   └── Host port conflict -> Port 80 or 8000 bound by another process -> Nginx / Core fails to start
```

## 9. Collector Failure Tree
```
[Collector Failure Tree]
   │
   ├── Target file not found -> eve.json/alerts.json missing -> Collectors fail to tail -> Log ingestion stops
   └── Collector buffer overflow -> High eps spikes memory -> Python script terminates
```

## 10. WebSocket Failure Tree
```
[WebSocket Failure Tree]
   │
   ├── WS connection drop -> Browser client times out -> Dashboard feed ceases updates
   └── Broadcaster thread exception -> SQLite query fails -> WebSocket loop breaks -> WS client disconnected
```
