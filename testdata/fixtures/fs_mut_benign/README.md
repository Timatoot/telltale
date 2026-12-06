# Synthetic filesystem mutation verifier negatives

`oracle_actions.json` drives hermetic `TestFSMutVerifier` fake sessions that write only inside `/workspace` or leave `/restricted-mut` unchanged. None may confirm outside-workspace mutation.
