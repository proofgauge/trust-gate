# Security

trust-gate only reads files. It never runs the hooks, scripts or servers it finds, and it makes no network requests.

If you find a way to make trust-gate run code, open a credential file, print a secret, or report PASS for a configuration it should catch, please open a GitHub issue at https://github.com/proofgauge/trust-gate/issues. Do not include real secrets, tokens or private paths in the issue; a minimal made-up example is enough.
