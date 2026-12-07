# E2EE forensics & privacy-hardened messenger (Phase 2 prototype)

    pip install -r requirements.txt
    python -m pytest -q

## Messenger (Part 2)

    python -m uvicorn messenger.server.app:app --port 8000
    python -m messenger.client.cli -p alice.json init --user alice
    python -m messenger.client.cli -p bob.json   init --user bob
    python -m messenger.client.cli -p alice.json send bob "hi"
    python -m messenger.client.cli -p bob.json   inbox          # or: chat alice

| Path | What |
|---|---|
| `messenger/crypto/` | AES-256-GCM, X25519/Ed25519/ML-KEM-768, PQXDH-style handshake, Double Ratchet, session |
| `messenger/server/app.py` | FastAPI relay: accounts, signed-prekey upload (signatures checked), bundle fetch, store-and-forward + websocket push |
| `messenger/server/ratelimit.py` | Improvement 1: per-requester bucket (429) + per-target OPK budget (serve without OPK, never refuse). `MESSENGER_LIMITER=off` = WhatsApp-like baseline |
| `messenger/client/keystore.py` | Improvement 2: state encrypted under a DEK wrapped by a non-exportable TPM key (fallback DPAPI) |
| `messenger/client/` | Client logic (sessions, prekey refill, PFS warning, on-demand + 48 h SPK rotation, 7-day grace), JSON state (plaintext until week-5 keystore), CLI |

## Forensic tool (Part 1, WhatsApp Web, own lab accounts only)

    python -m part1_forensics.acquire --profile "<Chrome User Data>/Default" --case cases/case01 --authorized "..."
    python -m part1_forensics.extract_web inventory --case cases/case01
    python -m part1_forensics.extract_web decrypt   --case cases/case01 --profile part1_forensics/profiles/whatsapp_web.json [--salt-hex ..]

WhatsApp Desktop (Windows) has been a WebView2 wrapper since 2025, so it uses the same pipeline:

    python -m part1_forensics.desktop find
    python -m part1_forensics.desktop acquire --package "<Packages>/<WhatsApp pkg>" --case cases/desktop01 --authorized "..."

Artifact scanner (used for the red-team comparison):

    python -m part1_forensics.scan_target --target "WhatsApp Desktop" --dir <copy> --out cases/scan01 [--try-dpapi]

`profiles/whatsapp_web.example.json` lists the storage locations to fill in from Kim et al. (2025) and the inventory output; the tool refuses to run while any value is `TODO`.

## Attack replay and formal models

    python -m attacks.prekey_pogo_sim all --out results/pogo     # depletion, online-status leak, key-ID fingerprinting
    # formal/: Tamarin + ProVerif models - see formal/README.md to run them

## Red-team and benchmarks (weeks 6-7)

    python -m redteam.run_redteam --out results/redteam      # our Part 1 tools vs our messenger, per key backend
    python -m redteam.compare <whatsapp scan.csv> results/redteam/scan_ours.csv --out results/redteam/comparison.md
    python -m bench.run_bench --out results/bench            # timings, sizes, limiter sweep (+ sweep.png)

## Report
`report/phase1_corrections.md` — fixes to the Phase 1 report requested by the reviewer.
