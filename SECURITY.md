# Security Policy

Report vulnerabilities privately through the repository security advisory flow or by opening a minimal issue that does not disclose exploit details.

Do not include real Seafile hosts, origin IPs, repo IDs, repo tokens, token-bearing upload links, library names, or private paths in public reports.

Local-path uploads reject final symlinks, require a regular file, check configured size limits before requesting an upload link, and upload from the same descriptor that was validated. Connect addresses only change which IP address the TCP connection goes to; the TLS server name and certificate check stay on the configured hostname, and a TLS failure on a connect address is an error rather than a fallback.

The `seafile-library` launcher reads exactly one named UTF-8 env file from the configured library profile directory, rejects symlinks and insecure permissions, does not evaluate shell syntax, and never reports profile paths or env values in errors.

Supported versions follow the latest released version until a formal release policy is published.
