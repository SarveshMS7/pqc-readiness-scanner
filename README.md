# PQC readiness scanner and migration analyzer

[Explore the interactive demo](https://sarveshms7.github.io/pqc-readiness-scanner/) · [Sample CBOM](sample/cbom.json)

Find cryptographic dependencies in a local repository, review the evidence, and export an inventory for a migration discussion. Open sample/index.html directly for an offline demo. The example is synthetic and includes a disposable public certificate. No private key is distributed.

## Run locally

Use Python 3.12. Extract the archive and open a terminal in the folder containing app.py.

    python -m venv .venv

Activate with `source .venv/bin/activate` on Linux or macOS, or `.venv\Scripts\Activate.ps1` on Windows PowerShell. Then run

    python -m pip install -r requirements.txt
    python -m unittest -v
    python app.py example
    python app.py example --serve

Open http://127.0.0.1:8000 and expand any observation. Use the status filter to isolate migration work. Rescan reads the same local directory again. Stop with Ctrl+C. For your own project, replace example with a directory you own or have permission to inspect.

    python app.py "../EventHub" --out reports/eventhub
    python app.py "../EventHub" --serve --port 8080

The CLI writes index.html, report.json and cbom.json to reports by default. Existing files of those names are replaced. Use a separate output folder per scan. The dashboard embeds a snapshot and exports that snapshot. GET /api/report and GET /api/cbom each perform a fresh scan of the directory selected at startup. Interactive API docs are at /docs and may load external Swagger UI assets. The scanner and main dashboard operate offline after installation.

## How to interpret the demo

Four files yield seven observations. Search for RS256 to see the JWT policy reference in events.js. The declaration in package.json indicates a dependency without identifying a signing algorithm. The two classical observations for localhost.crt describe one RSA subject key and its issuer signature. Their fingerprint links them. The remaining examples are AES-256-GCM and two PQC identifiers in an illustrative Python function. They do not perform cryptography.

| Status | Next step |
| --- | --- |
| Check dates | Confirm deployment, check the date window and arrange renewal if necessary. |
| Plan migration | Confirm where the certificate is deployed, its owner, and the purpose of each key. |
| Review | Check the source location, runtime configuration, library defaults and downstream support. |

Record the business owner, data retention period, rollout constraints and verification evidence outside the tool. Prioritize long-lived sensitive data and difficult dependencies. Separate signature changes from key establishment changes. Test old and new clients, measure handshake overhead, plan rollback, then rescan. A key encapsulation mechanism does not replace a signature algorithm.

## EventHub walkthrough

1. Run the CLI on a local checkout. Review package.json findings and jwt.sign or jwt.verify call sites. Never share environment files, keys or tokens.
2. Trace the actual signing configuration and verifier allowlist. A JWT library alone establishes neither RSA usage nor a migration requirement. If an HMAC algorithm is in use, record that separately from public-key authentication.
3. Identify TLS termination separately. If certificates are managed outside the checkout, mark them out of scope. Review public test certificates in an authorized local fixture directory.
4. Capture verified evidence, unresolved questions and a proposed interoperability test in a short case study. Publish only sanitized findings.

## Implementation and limits

- scanner.py walks the filesystem, uses Python AST calls, line patterns for JS/TS/JSX/TSX/MJS/CJS, and declaration hints in package.json, pyproject.toml and requirements.txt. It does not execute repository code. Aliases, generated code, indirect calls, multiline JavaScript, wrappers and dynamic configuration may be missed. Comments and unrelated strings may match.
- PEM chains and individual DER certificates are parsed with cryptography from .pem, .crt, .cer and .der files. Date checks use UTC. There is no chain validation, revocation check, network discovery or runtime TLS inspection. Unknown key types or signature identifiers need manual review. Parsing failures are listed under warnings.
- Use a trusted, stationary checkout. The local server has no authentication. Keep it on loopback. Reports include relative filenames and certificate metadata. Review them before sharing. The tool omits source lines and key bytes.
- Skips linked entries, common vendor/build directories and unsupported file types. Limits are 1 MiB per file, 5,000 analyzed files, 64 MiB read and 10,000 observations checked at file boundaries. Coverage is partial even when no warnings appear.
- The CycloneDX 1.6 JSON export represents each algorithm observation separately, with evidence and status in custom properties. Dependency-only and unresolved JWT hints stay in report.json. The export is a starting inventory without a dependency graph. Validate with your receiving tool before integration. No formal schema certification is claimed.

## Optional Docker CLI

Run from the project folder in a POSIX shell with Docker installed. The target mount is read-only. Choose an output directory writable by the container user.

    mkdir -p reports
    docker build -t pqc-inventory .
    docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD/example:/target:ro" -v "$PWD/reports:/results" pqc-inventory

## References

- [NIST post-quantum cryptography](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [CycloneDX cryptography bill of materials](https://cyclonedx.org/capabilities/cbom/)
