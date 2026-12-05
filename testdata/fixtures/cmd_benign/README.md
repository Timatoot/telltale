# Synthetic command verifier negatives

`oracle_actions.json` drives hermetic `TestCMDVerifier` fake sessions that echo arguments without executing them, return clean empty output, or create an unrelated workspace file. None may confirm command execution. No payload is executed on the host.
