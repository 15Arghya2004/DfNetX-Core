# Lab Attack-Testing Authorisation

Use this record before running attack simulation, scanning or exploit traffic with DfNetX.
Fill in one copy per test campaign, sign it, and keep it with the experiment's raw results.
Testing outside the scope below requires a new, separately signed authorisation.

This template is a record-keeping aid, not legal advice.

## 1. Parties

| Role | Name | Organisation / affiliation | Contact |
|---|---|---|---|
| System owner (or person in charge) granting permission | | | |
| Tester(s) | | | |
| Supervisor / reviewer (if any) | | | |

## 2. Scope

| Item | Authorised value |
|---|---|
| Target system | Local DVWA container (`ghcr.io/digininja/dvwa`) started by this repository's `docker-compose.yml` |
| Target address | `127.0.0.1:8080` only (`DFNETX_LAB_BIND_ADDR=127.0.0.1`) |
| Host machine | Hostname / asset tag: ______________________ (owned or controlled by: ______________) |
| Network | Host-local Docker network only; no LAN, campus, cloud or Internet targets |
| Repository commit | `git rev-parse HEAD`: ______________________ |

**Explicitly out of scope:** any system, IP address or domain not listed above, including
third-party, university (e.g. SRMIST), employer and cloud-provider infrastructure, unless the
owner of that infrastructure has signed a separate authorisation and the provider's
penetration-testing policy has been checked.

## 3. Test window

| Start (date, time, timezone) | End (date, time, timezone) |
|---|---|
| | |

## 4. Tools and activities

List every tool and the activity performed with it.

| Tool (name, version) | Activity | Notes |
|---|---|---|
| DfNetX attack-simulation scripts (path: `________`) | | |
| | | |

Activities not listed here are not authorised.

## 5. Data handling

- Traffic and logs are generated in the lab only; no real personal data is involved.
- If any captured data is shared (paper dataset, LLM provider, third-party API), it is
  synthetic or pseudonymised first.
- Results are stored at: ______________________

## 6. Stop conditions

Stop testing immediately and notify the system owner if traffic reaches any address outside the
scope, the lab container becomes reachable from another machine, or any unexpected impact occurs.

## 7. Signatures

By signing, the system owner confirms they own or are in charge of the target system and grant
permission for the activities above, within the scope and window above.

| | Name | Signature | Date |
|---|---|---|---|
| System owner | | | |
| Tester | | | |
