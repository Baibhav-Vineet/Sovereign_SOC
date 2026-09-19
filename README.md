# Sovereign AI SOC

A locally hosted, multi-agent Security Operations Center run like a cybersecurity agency.
You are the **CEO**: the agents investigate, vote, and *propose*; nothing active happens until you approve it.

* 100 % local: Ollama (LLMs + embeddings), Qdrant (vectors), SQLite (state). Endpoints that are not loopback/private are refused at start-up.
* LangGraph orchestration with a SQLite checkpointer, true parallel fan-out for the voting round, and a hard `interrupt()` human-in-the-loop gate.
* Zero-trust execution: the LLM never produces commands. Actions are validated, fingerprinted, HMAC-approved, argv-built and **dry-run by default**.

## Architecture map

```
 /var/log/auth.log ─┐                                    (Tier-0, no LLM)
 SIEM / JSONL ──────┼─► ingest.py ─► heuristic score ─► threshold + cooldown ─► incidents(queued) [SQLite]
 dashboard "Simulate"┘                                                                 │ claim (atomic)
                                                                                       ▼
 ┌──────────────────────────────── LangGraph (checkpointed to SQLite after every node) ─────────────────────────────────┐
 │                                                                                                                      │
 │  DIRECTOR.dispatch ── recall: entity history · related incidents · Qdrant semantic recall                            │
 │        │                                                                                                             │
 │        ├──► SOC Analyst ────┐   (each: own prompt, own evidence, returns structured VoteOut, cannot see the others)  │
 │        ├──► Threat Intel ───┤        threat-feed + IoC + campaign history                                            │
 │        ├──► DFIR Expert ────┼──► DIRECTOR.tally ── deterministic weighted consensus (consensus.py)                   │
 │        ├──► Red Team ───────┤        static triage / Volatility 3 (evidence-jailed)                                  │
 │        └──► Malware Analyst ┘   (non-voting consultant; static analysis only)                                        │
 │                                        │                                                                             │
 │                       unanimous SAFE ──┴─────────────────────────────────────────────► close (auto) ─► memory        │
 │                        else ▼                                                                                        │
 │  DIRECTOR.report ── LLM narrative + action *drafts* ─► validate / policy / fingerprint ─► staged (pending)           │
 │        ▼                                                                                                             │
 │  DIRECTOR.hitl_gate ══ interrupt() ══ graph HALTS here, state persisted, may wait days ═════════════════╗            │
 │                                                                                                          ║           │
 └──────────────────────────────────────────────────────────────────────────────────────────────────────────║───────────┘
                                                                                                            ║
   Streamlit CEO Console (read-only on graph) ── reads store ──► Threat Queue ──► you tick actions ──► signed decision row
                                                                                                            ║ (HMAC over incident + action ids)
   daemon.decision_loop ── verifies signature ── Command(resume=…) ══════════════════════════════════════════╝
        ▼
   DIRECTOR.execute ── only approved ∩ pending ∩ fingerprint-valid ─► ActionExecutor (dry_run | live) ─► close ─► Qdrant + entities
```

### Memory layers
| Layer | Store | Purpose |
|---|---|---|
| Graph state | LangGraph `SqliteSaver` (`var/checkpoints.sqlite`) | Crash-safe, resumable investigations; pending approvals survive restarts |
| Entity / campaign memory | `entities`, `incident_entities` (SQLite) | Exact recall of attacker IPs, hashes, domains; merges repeat activity into `CMP-…` campaigns |
| Semantic memory | Qdrant + `nomic-embed-text` | "Have we seen something like this?" over closed incidents |
| Conversational memory | `chat` table | Per-incident and global CEO ↔ Director dialogue |
| Audit trail | `audit_log` | Every vote, rejection, decision and execution |

## Quick start
```bash
bash scripts/setup_ubuntu.sh          # packages, Docker, Ollama (loopback), models, venv, Qdrant
source .venv/bin/activate
python -m pytest -q                   # 29 offline tests (mock LLM) - run these first
python -m soc.daemon --replay samples/events.jsonl        # terminal 1 (or: --tail /var/log/auth.log)
streamlit run dashboard/app.py --server.address 127.0.0.1 # terminal 2
```
Set `SOC_CEO_PASSPHRASE` and `SOC_PROTECTED_IPS` (gateway, DNS, your workstation) in `.env` before doing anything real.

## Voting rules (`soc/consensus.py`)
Confidence-weighted mean of SAFE=0 / SUSPICIOUS=.5 / MALICIOUS=1 with role weights (Threat 1.2, DFIR 1.2, SOC 1.0, Red Team 0.8).
≥ .70 MALICIOUS, ≥ .35 SUSPICIOUS. Crashed agents abstain; fewer than 3 valid votes → escalate to CEO. A single ≥ .85-confidence MALICIOUS
vote floors the result at SUSPICIOUS (minority report). Only a clean SAFE closes without you.

## Security model
| Threat | Control |
|---|---|
| Log content tries to prompt-inject an agent | `<untrusted_*>` fencing with tag-stripping, injection = evidence in every persona prompt, schema-constrained JSON output |
| Injected/hallucinated action (block gateway, disable root, `; rm -rf`) | Strict per-kind validators, protected IP/account lists, path allow/deny rules, verdict policy (`kill_process` needs MALICIOUS) |
| Agent forges or alters an approval | Action id = SHA-256(incident, kind, target); approval = HMAC-SHA256 over incident + ids; executor re-validates and requires status `pending` (no replays) |
| Dashboard compromise → command execution | Dashboard never imports the graph/executor; it can only write signed decisions (key in `var/.approval_key`, 0600) |
| Artifact path tricks (`../../etc/shadow`, symlinks) | Evidence jail: resolved path must stay under `SOC_EVIDENCE_DIR` |
| Data leaves the box | Endpoint sovereignty check; Docker ports bound to 127.0.0.1; optional `ufw default deny outgoing` after models are pulled |
| Malware analysis executes a sample | Static only: hashing, entropy, strings, patterns. Nothing is executed or imported |

## Going live (only after weeks of dry-run)
1. `SOC_EXECUTION_MODE=live` in `.env`.
2. Run the daemon as a dedicated `soc` user. Grant it only what it needs, preferably through tiny wrapper scripts; a direct sudoers rule looks like:
   ```
   soc ALL=(root) NOPASSWD: /usr/sbin/ufw insert 1 deny from * to any, /usr/sbin/usermod --lock *, /bin/kill -TERM *
   ```
   (sudoers wildcards are loose - the Python validators are the real gate, sudoers is the seatbelt.)
3. Keep `SOC_PROTECTED_IPS` / `SOC_PROTECTED_ACCOUNTS` complete.

## Known limits / extension points
* Verified here with a scripted fake model (fan-out, tally, interrupt/resume, forged-approval rejection, daemon loop, dashboard approval flow). Tune prompts and thresholds against your real models and logs; 8B-class models will disagree with each other more than frontier models do, which is what the tally is for.
* MITRE IDs are model-asserted and flagged as such in reports.
* Ingestion ships an `auth.log` parser + JSONL reader. Add parsers (auditd, Sysmon, Zeek, Suricata EVE) by emitting `SecurityEvent`s in `soc/ingest.py`.
* `isolate_host` / EDR actions are deliberately not built in; add a new `ActionKind`, a validator and a `POLICY` entry.
* Swap SQLite for Postgres by using `langgraph-checkpoint-postgres` in `soc/graph.py` and porting `Store`.
