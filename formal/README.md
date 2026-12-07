# Formal models

| File | Tool | What it checks |
|---|---|---|
| `pqxdh.spthy` | Tamarin | secrecy, implicit auth, harvest-now-decrypt-later, FS with/without OPK, degraded flag; `-D=UNSIGNED_OPK` shows the OPK-substitution attack on X3DH-style unsigned OPKs |
| `pqxdh_fs.pv` | ProVerif | FS after full device compromise (OPK vs no-OPK session) |
| `pqxdh_hndl.pv` | ProVerif | harvest-now-decrypt-later: all DH secrets leak, ML-KEM key doesn't |

Expected results are written at the top of each file. **These models have not been run yet** -
record the actual output (and Tamarin/ProVerif versions, run time, RAM) in the report.

## Running (WSL Ubuntu, no root needed)

    mkdir -p ~/tools && cd ~/tools
    curl -LO https://github.com/tamarin-prover/tamarin-prover/releases/download/1.12.0/tamarin-prover-1.12.0-linux64-ubuntu.tar.gz
    curl -LO https://github.com/maude-lang/Maude/releases/download/Maude3.5.1/Maude-3.5.1-linux-x86_64.zip
    mkdir -p tamarin maude && tar xzf tamarin-prover-1.12.0-linux64-ubuntu.tar.gz -C tamarin
    python3 -c "import zipfile;zipfile.ZipFile('Maude-3.5.1-linux-x86_64.zip').extractall('maude')"
    chmod +x maude/maude tamarin/tamarin-prover
    export PATH=$HOME/tools/maude:$HOME/tools/tamarin:$PATH

    cd /mnt/c/Users/<you>/Projects/Crypto
    tamarin-prover --prove formal/pqxdh.spthy
    tamarin-prover --prove -D=UNSIGNED_OPK formal/pqxdh.spthy

ProVerif: `opam install proverif` (needs opam), or the binary from
https://bblanche.gitlabpages.inria.fr/proverif/ , then `proverif formal/pqxdh_fs.pv`.

If a lemma that should verify does not terminate, try `--heuristic=O` or
`--stop-on-trace=SEQDFS`, and report it rather than weakening the lemma silently.
