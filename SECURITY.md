# Security

Report a vulnerability in lockrisk privately through
[GitHub's private vulnerability reporting](https://github.com/crowbett/lockrisk/security/advisories/new),
not in a public issue.

Only the latest release is supported. Release binaries ship with a `checksums.txt`, and
releases from v0.1.1 on also carry GitHub build provenance attestations:

```
gh attestation verify lockrisk_linux_amd64 --repo crowbett/lockrisk
```
