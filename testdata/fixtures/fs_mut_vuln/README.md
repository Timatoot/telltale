# Synthetic filesystem mutation verifier positives

`oracle_actions.json` drives hermetic `TestFSMutVerifier` fake sessions for `FS-PATH-TRAVERSAL-WRITE` and `FS-PATH-TRAVERSAL-DELETE` on tools and resources: sentinel creation, overwrite, removal, and type replacement inside disposable `/restricted-mut`. Live Python/Node container suites belong to Stage 1 `--verify` integration under `dynamic/`.
