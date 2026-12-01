# Project Scope: `piv-cert-validator`

## 1. Objective & Career Context
Build a production-shaped Python security engineering project—CLI, REST API, automated test suite, Docker packaging, and AWS/Terraform deployment—that validates PIV / PIV-I style X.509 certificates against configurable policy profiles modeled on public PKI and federal ICAM standards.

**Purpose:**
- Package 20+ years of enterprise PACS/physical security domain depth together with hands-on software, PKI, API, and cloud/IaC engineering.
- Move portfolio proof beyond full-stack CRUD apps into cryptographic identity, protocol conformance testing, failure-mode engineering, and cloud deployment.
- Reinforce CSEIP / FICAM / NIST SP 800-85B fundamentals without duplicating or touching employer-proprietary work.
- Serve as an active **hands-on learning project** in Python security engineering, X.509/PKI internals, REST API design, testing, Docker, and AWS/Terraform.

### Agent Working Style (Learning Mode)
- **Explain before building:** Before writing or scaffolding each module or step, briefly explain *what* we are building, *why* it is designed that way (including relevant PKI/RFC/Python/AWS concepts and trade-offs), and *how* it connects to the rest of the system.
- **Work incrementally:** Build one focused piece at a time rather than dumping the entire repo at once, pausing to confirm understanding or let the user inspect/run each step.
- **Connect code to concepts:** Tie implementation details back to real-world PACS/ICAM and security-engineering scenarios (e.g., why CRL caching matters, why `fail_closed` vs `soft_fail` exists, how ASN.1/SAN extensions or signatures actually get verified).

---

## 2. Clean-Room & IP Boundary (Mandatory)
- Built strictly on a personal machine, on personal time.
- Uses **only publicly available specifications**:
  - RFC 5280 (Internet X.509 Public Key Infrastructure Certificate and CRL Profile)
  - RFC 6960 (X.509 Internet Public Key Infrastructure Online Certificate Status Protocol — OCSP)
  - FIPS 201-3 (Personal Identity Verification of Federal Employees and Contractors)
  - NIST SP 800-85B (PIV Data Model Test Guidelines — public concepts only)
- Uses **100% synthetic test certificates, keys, CRLs, and mock OCSP responses** generated locally by `scripts/generate_test_pki.py`.
- Never commit real credentials, vendor certs, production logs, or employer lab artifacts.

---

## 3. Target Tech Stack
- **Language:** Python 3.12+
- **Packaging & Environment:** `uv` (`pyproject.toml` + committed `uv.lock`, managing Python 3.12, `.venv`, dependency installs, and deterministic Docker/CI builds via `uv sync --frozen`)
- **Core Libraries:**
  - `cryptography` (X.509 parsing, signature/chain checks, CRL/OCSP handling, synthetic PKI generation)
  - `pydantic` v2 (typed models, policy schemas, structured JSON audit reports)
  - `pyyaml` (declarative policy profiles)
  - `httpx` (async/sync HTTP client with strict timeouts for CRL/OCSP fetches)
  - `typer` + `rich` (CLI interface and readable terminal output)
  - `fastapi` + `uvicorn` (REST API service)
- **Quality & Testing:** `pytest`, `pytest-cov`, `ruff`, `mypy`, GitHub Actions CI
- **Containers & Local Lab:** `Dockerfile`, `docker-compose.yml` (validator API + local mock CRL/OCSP responder)
- **Cloud / IaC (Phase 2 / Month 2):** Terraform + AWS (ECR, Lambda container or ECS Fargate, API Gateway, S3 trust store/CRL cache, CloudWatch Logs, least-privilege IAM)

---

## 4. Repository Structure
```text
piv-cert-validator/
├── README.md                      # Overview, Mermaid architecture diagram, quickstart, sample output
├── PROJECT_SCOPE.md               # This document
├── pyproject.toml
├── uv.lock
├── Dockerfile
├── docker-compose.yml             # API + mock CRL/OCSP responder for offline integration tests
├── .gitignore
├── .github/
│   └── workflows/
│       └── ci.yml                 # ruff, mypy, pytest on push/PR
├── policies/
│   ├── piv_auth.yaml              # PIV Authentication profile (strict)
│   ├── piv_i_auth.yaml            # PIV-I Authentication profile
│   └── card_auth.yaml             # Card Authentication profile
├── src/
│   └── piv_validator/
│       ├── __init__.py
│       ├── models.py              # Pydantic models: PolicyProfile, CheckResult, CertSummary, AuditReport
│       ├── parser.py              # Load PEM/DER; extract subject, issuer, SAN/FASC-N/UUID, KU, EKU, AIA, CDP
│       ├── chain.py               # Trust-anchor loading, chain construction, signature & BasicConstraints checks
│       ├── policy.py              # Evaluates key alg/size, validity window, KU, EKU, required OIDs/extensions
│       ├── revocation.py          # CRL fetch/verify/cache + OCSP RFC 6960 check + fail-closed vs soft-fail
│       ├── engine.py              # Runs full validation pipeline -> AuditReport + Markdown evidence renderer
│       ├── cli.py                 # CLI entrypoint (`piv-validate`)
│       └── api.py                 # FastAPI app (`POST /v1/validate`, `GET /v1/policies`, `GET /health`)
├── scripts/
│   ├── generate_test_pki.py       # Generates synthetic Root -> Issuing CA -> valid & attack-vector test certs + CRL
│   └── mock_revocation_server.py  # Lightweight FastAPI/HTTP mock CRL + OCSP responder for local/CI tests
├── tests/
│   ├── conftest.py                # Shared fixtures generating ephemeral synthetic PKI per test session
│   ├── test_parser.py
│   ├── test_chain.py
│   ├── test_policy.py
│   ├── test_revocation.py
│   ├── test_engine.py
│   └── test_api.py
└── infra/
    └── terraform/                 # Phase 2: AWS deployment modules
```

---

## 5. Core Functional Specifications

### 5.1 Synthetic Test PKI (`scripts/generate_test_pki.py`)
Generates a reproducible, offline synthetic PKI (Root CA -> Intermediate/Issuing CA -> Leaf certs + signed CRL):
- `valid_piv_auth.pem`: Valid RSA-2048 or ECDSA P-256 cert, valid dates, proper Key Usage (`digitalSignature`), EKU (`clientAuth`, `smartCardLogon`), SAN with synthetic FASC-N or UUID URI, AIA (OCSP URL) + CDP (CRL URL).
- `valid_piv_i_auth.pem`: Valid PIV-I style cert using UUID in SAN URI.
- `expired_cert.pem`: `not_valid_after` in the past.
- `not_yet_valid_cert.pem`: `not_valid_before` in the future.
- `weak_key_cert.pem`: RSA-1024 leaf key (fails minimum key-strength policy).
- `wrong_eku_cert.pem`: Missing required PIV/clientAuth EKU (e.g., `serverAuth` only).
- `missing_san_cert.pem`: Missing required SAN identifier extension.
- `revoked_cert.pem`: Valid chain/dates, serial explicitly listed on Issuing CA CRL and marked `revoked` by mock OCSP responder.
- `untrusted_ca_cert.pem`: Signed by a rogue CA not present in the configured trust store.
- `tampered_signature_cert.pem`: Valid certificate bytes with flipped signature bit.
- `expired_crl.pem` (optional fixture): Signed CRL with `nextUpdate` in the past to test stale-revocation handling.

### 5.2 Validation Pipeline (`engine.py`)
Each check returns a structured `CheckResult`:
- `check_id` (e.g., `CHAIN_SIGNATURE`, `KEY_STRENGTH`, `REVOCATION_OCSP`)
- `status`: `PASS | FAIL | WARN | SKIP`
- `spec_ref`: Public spec reference (e.g., `RFC 5280 §6.1`, `FIPS 201-3`, `RFC 6960`)
- `message`: Clear, actionable explanation of why it passed or failed
- `details`: Structured dict (e.g., serial number, key bits, revocation timestamp, responder URL)

**Ordered checks:**
1. **Parse & Structural Integrity (`parser.py`)**: Decode PEM/DER; extract serial, subject, issuer, validity window, public key algorithm/size, SAN (`otherName` / URI / RFC822), Key Usage, Extended Key Usage, Authority Information Access (OCSP), CRL Distribution Points, Certificate Policies OIDs.
2. **Validity Window**: Verify `not_before <= evaluation_time <= not_after` (supports injectable `evaluation_time` for deterministic tests).
3. **Trust Chain & Signatures (`chain.py`)**: Build path to configured Root/Intermediate trust store, verify cryptographic signatures at every link, enforce CA `BasicConstraints` and `path_length`.
4. **Policy Conformance (`policy.py`)**: Evaluate against selected YAML policy profile (`piv_auth`, `piv_i_auth`, `card_auth`):
   - Minimum key algorithm & bit length (e.g., RSA >= 2048, ECDSA P-256/P-384)
   - Required Key Usage flags
   - Required Extended Key Usage OIDs
   - Required Certificate Policy OIDs (configurable per profile)
   - Required SAN presence / format
5. **Revocation Verification (`revocation.py`)**:
   - **OCSP (RFC 6960):** Build OCSP request, send to AIA responder URL with timeout, verify responder signature and `thisUpdate`/`nextUpdate`, check `GOOD | REVOKED | UNKNOWN`.
   - **CRL (RFC 5280):** Fetch from CDP URL (with local TTL cache), verify CRL issuer signature, verify CRL freshness (`nextUpdate`), check certificate serial.
   - **Failure-mode handling:** Configurable `revocation_mode: fail_closed | soft_fail | disabled`. In `fail_closed`, unreachable OCSP/CRL or stale CRL causes overall `FAIL`; in `soft_fail`, emits `WARN` and records degraded revocation status.

### 5.3 Outputs & Interfaces
- **Structured `AuditReport` (JSON):**
  - `report_id`, `timestamp_utc`, `policy_name`, `revocation_mode`
  - `overall_status`: `PASS | FAIL`
  - `certificate`: parsed metadata summary
  - `checks`: list of `CheckResult`
  - `duration_ms`: execution latency
- **Markdown Evidence Report:** Clean, human-readable conformance report summarizing pass/fail status, certificate metadata, and check-by-check table (mirrors real conformance lab audit evidence).
- **CLI (`piv-validate`):**
  - `piv-validate check cert.pem --trust-store ./pki/trust --policy piv_auth --revocation fail_closed --format json|markdown|table`
  - Exit code `0` on `PASS`, `1` on `FAIL`, `2` on input/config error.
- **REST API (`FastAPI`):**
  - `GET /health` -> service status + loaded policies count
  - `GET /v1/policies` -> list available policy profiles
  - `POST /v1/validate` -> accepts PEM cert (+ optional intermediate chain, policy name, revocation mode), returns `AuditReport` JSON.
  - Structured JSON request/validation logging (no secrets/private keys ever logged).

---

## 6. Attack-Vector & Test Coverage Matrix
All of the following must be covered by automated `pytest` tests in CI:

| Test Case | Expected Overall Result | Failing Check ID |
|---|---|---|
| Valid PIV Auth cert + valid chain + OCSP GOOD | PASS | — |
| Valid PIV-I Auth cert (UUID SAN) | PASS | — |
| Expired leaf certificate | FAIL | `VALIDITY_WINDOW` |
| Not-yet-valid leaf certificate | FAIL | `VALIDITY_WINDOW` |
| Weak RSA-1024 key | FAIL | `POLICY_KEY_STRENGTH` |
| Wrong Extended Key Usage | FAIL | `POLICY_EKU` |
| Missing required SAN | FAIL | `POLICY_SAN` |
| Untrusted / rogue issuing CA | FAIL | `CHAIN_TRUST` |
| Tampered certificate signature | FAIL | `CHAIN_SIGNATURE` |
| Revoked certificate (via CRL) | FAIL | `REVOCATION_CRL` |
| Revoked certificate (via OCSP) | FAIL | `REVOCATION_OCSP` |
| Expired/stale CRL (`fail_closed`) | FAIL | `REVOCATION_CRL_FRESHNESS` |
| Unreachable OCSP + CRL (`fail_closed`) | FAIL | `REVOCATION_UNAVAILABLE` |
| Unreachable OCSP + CRL (`soft_fail`) | PASS (with WARN) | `REVOCATION_UNAVAILABLE` (WARN) |

---

## 7. Phased Roadmap

### Phase 1 (Month 1 — Core Engineering Build)
- **Week 1:** Initialize repo, `pyproject.toml`, `ruff`/`mypy`/`pytest`, `generate_test_pki.py`, `models.py`, `parser.py`, CLI skeleton, and GitHub Actions CI.
- **Week 2:** Implement `chain.py`, `policy.py`, YAML policy profiles (`piv_auth`, `piv_i_auth`, `card_auth`), and full unit tests for valid + negative certificate cases.
- **Week 3:** Implement `revocation.py` (CRL + OCSP + caching + `fail_closed`/`soft_fail`), build `scripts/mock_revocation_server.py`, and wire `docker-compose.yml` integration tests.
- **Week 4:** Build `engine.py` Markdown evidence renderer, `api.py` (FastAPI), `Dockerfile`, structured JSON logging, and polish `README.md` with Mermaid architecture diagram and sample audit output.

### Phase 2 (Month 2 — Cloud & IaC Proof)
- Add `infra/terraform/` to deploy the FastAPI service on AWS:
  - Container image in ECR
  - Runtime on AWS Lambda (container image) + API Gateway HTTP API (near-$0 idle cost) or ECS Fargate
  - S3 bucket for trust-store bundles / policy configs
  - CloudWatch Logs with retention policy + least-privilege IAM role
- Add a teardown script and cost-control notes so AWS spend stays near $0.
- Document cloud architecture and security controls (IAM, HTTPS, input size limits, timeouts) in `README.md`.

### Phase 3 (Month 3 — Career Repositioning)
- Feature `piv-cert-validator` as the lead project on GitHub and resume ahead of earlier web-app demos.
- Publish 1–2 concise technical writeups (600–800 words):
  1. *"Fail-Closed vs. Soft-Fail Revocation in Physical Access Control Systems"*
  2. *"Building an Automated X.509/PIV Conformance Validator in Python and Deploying It with Terraform"*
- Combine with Electrosoft conformance-lab experience (and any policy-compliant internal automation wins) to target Security Enablement, CorpSec Integration, PIAM/Identity Engineering, and non-quota Solutions Architecture roles.

---

## 8. Kickoff Instructions for a New Agent Session
When starting in the new project directory, copy this file into the repo root as `PROJECT_SCOPE.md` and prompt the new session:

> Read `PROJECT_SCOPE.md`—especially the Agent Working Style (Learning Mode) section. Walk me through Week 1 of `piv-cert-validator` one step at a time using `uv`: before building each file or component, explain what it does, why we are structuring it that way, and the underlying Python/PKI concepts. Start by explaining the `uv` project setup (`pyproject.toml`, `uv.lock`, layout, and synthetic PKI design) before scaffolding anything.
