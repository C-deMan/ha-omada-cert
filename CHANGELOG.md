# Changelog

## [1.5.2] - 2026-12-30

### Added
- **Omada SDN Controller v6.3 / v6.4 Compatibility Documentation**: Documented verified support for Omada SDN Controller v6 (tested on OC200 v1.0 up to controller `6.4.0.57` / firmware `1.43.14`) and Home Assistant `2026.x`, updated `README.md` and `DOCS.md` to reflect Web API v2 configuration and split-horizon DNS best practices.
- **Controller Version Logging**: Logs the detected Omada Controller version from `/api/info` during deployment for easier troubleshooting.
- **Live Auto-Refreshing Daemon Logs in Web UI**: The Ingress dashboard now automatically refreshes `/api/logs` every 15 seconds and after manual actions complete.

### Fixed
- **Persistent Daemon Log File (`/data/addon.log`)**: Properly teed `run.sh` stdout/stderr to `/data/addon.log` (with automatic startup line-count trimming) and appended Web UI action output so the Ingress dashboard's *Add-on Daemon Activity Log* panel actually populates.
- **Force Renew `/ssl` Sync**: Pressing **Force Renew Certificate Now** in the Web UI now also copies the renewed certificate files to `/ssl/<ssl_subdir>` (matching scheduled runs).
- **Port 443 Priority for Hardware Controllers**: When `omada.url` omits an explicit port, `deploy_omada.py` now prioritizes port `443` (OC200/OC300/OC400 default) before falling back to `:8043`.

### Security & Reliability
- **Eliminated `shell=True` in `web_server.py`**: Switched subprocess invocations to argument lists (`shell=False`) and HTML-escaped all dynamic values rendered in the Ingress dashboard.
- **Multi-Threaded Ingress Server**: Switched from `HTTPServer` to `ThreadingHTTPServer` so long-running certificate actions do not block dashboard or log requests.

## [1.5.1] - 2026-12-05

### Fixed
- **Web API v2 Multipart Upload Metadata (`code -1001`)**: Sends the required JSON `data` multipart part (`{"cerName": ...}` / `{"keyName": ...}` with `application/json`) alongside `file` on `/api/v2/files/controller/certificate` and `/api/v2/files/controller/key`, with automatic format fallbacks.

### Added
- **Copy Output / Copy Logs Buttons**: Added clipboard copy buttons (with iframe-safe fallback) to the Ingress Web UI consoles.
- **Mirror Web UI Action Logs**: Action button output is now also printed to container stdout so it appears in Home Assistant's add-on logs.

## [1.5.0] - 2026-12-05

### Added
- **Omada Web API v2 Support (Full Upload + Activation + Optional Reboot)**:
  - Authenticates via `POST /{omadacId}/api/v2/login` using a local Omada admin `username` and `password` (`TPOMADA_SESSIONID` cookie + `Csrf-Token`).
  - Uploads certificate (`fullchain.pem`, fallback `cert.pem`) and RSA PKCS#1 private key via `/api/v2/files/controller/certificate` and `/api/v2/files/controller/key`.
  - Commits and activates the certificate (`enable: true`) via `PATCH /{omadacId}/api/v2/controller/setting`.
  - Added `omada.reboot_on_update` option (default `true`): reboots the controller via `POST /{omadacId}/api/v2/cmd/reboot` only when a new certificate is uploaded and enabled and live TLS has not yet switched over.
  - Cleanly logs out via `POST /{omadacId}/api/v2/logout` after each run.
  - Keeps OpenAPI `client_id`/`client_secret` optional in `config.yaml` schema for backwards-compatible upgrades.
- **Updated Ingress Dashboard**: Displays active authentication mode (`Web API v2` vs `OpenAPI`) and `reboot_on_update` state.

## [1.4.11] - 2026-12-05

### Fixed
- Fixed `NameError` typo (`omadacId` → `omadac_id`) in `enable_openapi_certificate()` route list.

## [1.4.10] - 2026-12-05

### Fixed
- **Expanded & Faster Certificate Activation Probing**: Added parent Omada settings endpoints (`PATCH`/`PUT /openapi/v1/{omadacId}/system/setting`, `/controller/setting`, `/setting/controller`, `/system/setting/https-certificate`) with nested `{"certificate": {...}}` payloads, and short-circuited `-1600` unsupported routes to avoid redundant retries and surface actionable API responses.

## [1.4.9] - 2026-12-05

### Fixed
- **Strict Live TLS Verification Before Skipping Upload**: Only skip deployment when the Omada Controller's live TLS certificate SHA-256 fingerprint actually matches the local certificate and custom certificates are enabled. Prevents skipped renewals when an older PEM cert is enabled or when a prior run failed to activate the certificate.
- **Explicit Certificate Enable Verification & Error Reporting**: `upload_openapi_cert_and_key()` now verifies that `enable_openapi_certificate()` succeeded and `enable` is `True` before reporting success, and logs sample Omada API error responses at `ERROR` level when enabling fails.
- **Fullchain Upload with Leaf Fallback**: Uploads `fullchain.pem` first so clients (such as Home Assistant's `tplink_omada` integration) receive the full certificate chain, falling back to `cert.pem` if the controller rejects the chain.
- **Post-Deployment Live TLS Re-Probe**: Re-checks the controller's live TLS certificate after deployment and logs a clear warning if a controller restart is required to activate it.

### Changed
- **Removed Deprecated 32-bit Architectures**: Removed `armhf`, `armv7`, and `i386` from `config.yaml` and `build.yaml` to eliminate Home Assistant Supervisor deprecation warnings.

## [1.4.8] - 2026-08-31

### Changed
- **Schema Option Cleanup**: Removed the redundant `"every day"` option from `schedule_frequency`, leaving the clean choices: `daily`, `weekly`, `monthly`.
- Updated documentation and scripts to reflect the clean schedule options.

## [1.4.7] - 2026-08-31

### Added
- **Web UI Logo & Visual Improvements**: Embedded the official add-on logo in the Ingress web dashboard header.
- **Removed Redundant Controls**: Removed the force checkbox in favor of the dedicated one-click **⚡ Force Renew Certificate Now** action button.
- **Documentation & Privacy Cleanup**: Sanitized domain references across all documentation and changelogs to generic placeholders (`omada.yourdomain.com`).

## [1.4.6] - 2026-08-31

### Changed
- **Removed Reboot Mechanisms**: Completely removed all controller reboot endpoints, commands, and UI buttons across the add-on scripts, web dashboard, and documentation.
- **Wording Cleanup**: Updated text references from "Unencrypted RSA" to standard "RSA PEM".

## [1.4.5] - 2026-08-31

### Fixed
- **Prevent Unnecessary Re-Uploads on Startup**:
  - Added SNI hostname to the live TLS probe when checking controller endpoints on IP addresses, ensuring Omada returns the active domain certificate rather than the default self-signed fallback.
  - Added persistent fingerprint matching (`/data/last_deployed_cert_fingerprint`), so the add-on recognizes when the controller already has the current certificate installed and avoids repeating the upload cycle on container restarts.

## [1.4.4] - 2026-08-31

### Added
- **Automated Certificate Commit & Apply**: When uploading the certificate and key files, the add-on now queries the newly created `cerId` & `keyId` and executes the commit setting request (`PUT/PATCH /system/setting/certificate` with `enable: true`, `cerId`, `keyId`, `cerType: PEM`). This programmatically replicates pressing the **Save** button in the Web UI, activating the certificate immediately without requiring a full reboot.

## [1.4.3] - 2026-08-31

### Added
- **Omada Controller Reboot Button in Web Dashboard**: Added on-demand **⚡ Reboot Omada Controller** button in the Ingress web dashboard calling `deploy_omada.py reboot` across candidate Omada OpenAPI & Web API reboot endpoints.

## [1.4.2] - 2026-08-31

### Fixed
- **Resilient Fallback to Existing Production Certificate**: If Certbot hits Let's Encrypt duplicate certificate rate limits (5 certs/week) due to rapid re-issuance attempts, the add-on automatically falls back to deploying the valid production certificate already saved on disk to the Omada Controller.
- Prevented lingering `/data/force_cert_renewal` flag files from causing repeated rate limit triggers.

## [1.4.1] - 2026-08-31

### Added
- **Custom Add-on Branding & Icons**: Added custom `icon.png` and `logo.png` representing SSL encryption, Cloudflare, and TP-Link Omada networking for the Home Assistant Add-on store and dashboard.
- **Cleaned deploy_omada.py**: Streamlined API interaction to only verified OpenAPI endpoints on port 443, added explicit logging of the exact working URL on each step, and removed all reboot references.

## [1.4.0] - 2026-08-31

### Changed
- **Direct Production Mode Default**: Completely removed the staging argument and options. All requests and renewals now explicitly and solely target the official Let's Encrypt Production ACME directory (`https://acme-v02.api.letsencrypt.org/directory`), ensuring certificates are always issued by trusted public CAs with full SAN recognition.
- Automatically replaces any existing staging certificates on the next check or on clicking **⚡ Force Renew Certificate Now**.

## [1.3.5] - 2026-08-31

### Added
- **Force Renewal Action & Option in Web UI Dashboard**:
  - Added dedicated **⚡ Force Renew Certificate Now** button in the Web UI.
  - Added a toggle checkbox **"Force full Let's Encrypt renewal on next check (bypasses expiration check)"**.
  - Invokes Certbot with `--force-renewal` immediately requesting fresh production/RSA certificates and pushing them to Omada.

## [1.3.4] - 2026-08-31

### Added
- **Automatic Staging to Production Transition**: Added automatic certificate issuer inspection. When `letsencrypt_staging: false` (production default), the add-on automatically detects if any previous staging/test certificates exist in `/data/letsencrypt` and forces an immediate renewal against Let's Encrypt's official Production ACME directory (`https://acme-v02.api.letsencrypt.org/directory`), obtaining a real browser-trusted certificate.

## [1.3.3] - 2026-08-31

### Fixed
- **Certificate Chain & Leaf Upload Optimization**: Ensured the server leaf certificate (`cert.pem`) is prioritized for upload so the controller recognizes the host subject and SANs (`omada.yourdomain.com`).

## [1.3.2] - 2026-08-31

### Added
- **Explicit Certificate Enablement**: Added `enable_openapi_certificate` API call after certificate and RSA key uploads to set `enable: true` in Omada Controller system settings.

## [1.3.1] - 2026-08-31

### Fixed
- Added `--cert-name "$PRIMARY_DOMAIN"` to Certbot arguments, allowing seamless non-interactive migration from previous ECDSA keys to 2048-bit RSA keys without prompt errors.

## [1.3.0] - 2026-08-31

### Added
- **Enforced 2048-bit Unencrypted RSA Private Keys**:
  - Configured Certbot to explicitly generate 2048-bit RSA keys (`--key-type rsa --rsa-key-size 2048`).
  - Added automatic inspection of existing keys to detect non-RSA formats (e.g. default ECDSA), automatically triggering renewal to RSA format.
  - Added PKCS#1 format conversion (`-----BEGIN RSA PRIVATE KEY-----`) in `deploy_omada.py` so TP-Link Omada Controllers (OC200/OC300) accept the certificate key without "Invalid key. Only unencrypted RSA keys can be used" errors.
- **Schedule Frequency (Daily / Weekly / Monthly)**:
  - Added `schedule_frequency` option: `every day` (or `daily`), `weekly`, `monthly`.
  - Added `schedule_time` option: e.g. `03:00` (runs daily, weekly on Sundays, or monthly on the 1st).
  - Also runs automatically on add-on start or restart.
- **Temporarily Removed Reboot Option**:
  - Streamlined deployment flow and dashboard to focus on certificate synchronization and validation.

## [1.2.3] - 2026-08-31

### Added
- **Enhanced Omada Reboot Handling (`cmd/reboot`)**:
  - Added support for `POST /openapi/v1/{omadacId}/cmd/reboot` and `POST /{omadacId}/api/v2/cmd/reboot`.
  - Parses and logs the estimated reboot delay returned by the controller (`delay` in seconds).
  - Explicitly sends `Content-Type: application/json` headers with access token on reboot requests.

## [1.2.2] - 2026-08-31

### Fixed
- **Automatic Controller Reboot on Update**: Added automatic reboot trigger immediately upon successful certificate upload if `reboot_controller_on_update` is enabled.
- **Scheduled Check & Maintenance Window**: Certificate renewal check and maintenance cycle now execute:
  1. Whenever the add-on is started or restarted.
  2. At the user-configured maintenance window (e.g. `schedule_day: any` at `schedule_time: 03:00`), ensuring all checks, renewals, and reboots occur strictly within the scheduled maintenance slot.

## [1.2.1] - 2026-08-31

### Fixed
- Fixed `json.decoder.JSONDecodeError` during `deploy_omada.py` invocation by removing accidental code duplication and adding safe fallback checking when reading `options.json`.

## [1.2.0] - 2026-08-31

### Added
- **Home Assistant Ingress Web Dashboard**: Added an interactive web UI panel to Home Assistant with real-time status of Let's Encrypt and Omada Controller certificates.
- **Interactive Action Buttons**:
  - **Check & Sync Certificate Now**: Triggers on-demand certificate verification and deployment.
  - **Reboot Omada Controller Now**: Sends an immediate reboot command via OpenAPI to apply newly imported certificates.
  - **Clear Log File**: Clears add-on activity logs with one click.
- **Omada Maintenance Window & Reboot Scheduling**:
  - Automatically schedules controller reboots after certificate renewal to apply changes without disrupting daytime network traffic.
  - Configurable `reboot_schedule_day` (e.g., `any`, `sunday`) and `reboot_schedule_time` (e.g., `03:00` or `immediate`).
- **Cleaned up Authentication**: Removed legacy username/password authentication options across all scripts and configuration schemas, streamlining to secure OpenAPI Application Client credentials (`client_id` and `client_secret`).

## [1.1.8] - 2026-08-31

### Added
- **Live Omada Certificate Expiration & Match Verification**:
  - Removed local hash caching check in `run.sh` that previously skipped `deploy_omada.py`.
  - Added live TLS certificate inspection on the Omada Controller (comparing SHA256 fingerprint, subject, and expiration against the local Let's Encrypt certificate).
  - Inspects Omada controller certificate status (`enable: True`/`False`) via OpenAPI.
  - Automatically detects if the certificate served by Omada is expired, disabled, or self-signed, and initiates upload accordingly.

## [1.1.7] - 2026-08-31

### Added
- **Separate SSL Key Upload for OpenAPI PEM Mode**: Added support for `POST /openapi/v1/{omadacId}/system/setting/ssl-key` (`keyName=privkey.pem`) alongside `POST /openapi/v1/{omadacId}/system/setting/certificate` (`cerName=fullchain.pem`). This matches Omada's OpenAPI PEM certificate specification where certificate and private key are uploaded via their dedicated endpoints.

## [1.1.6] - 2026-08-31

### Fixed
- Prioritized OpenAPI port 443 routes during discovery and authentication to eliminate probing delays on port 8043.
- Added automatic before-and-after certificate status verification to log the updated `cerType`, `enable`, and certificate name directly from Omada.

## [1.1.5] - 2026-08-31

### Added
- **Omada Web UI PEM Mode Support**: Implemented exact multipart form payloads matching the Omada Controller Web UI "HTTPS Certificate" import dialog (PEM format with separate `SSL Certificate` and `SSL Key`, without password requirement).
- Added support for `/api/v2/system/setting/certificate` and `/api/v2/system/setting/ssl` endpoints.

## [1.1.4] - 2026-08-31

### Added
- **Official Omada OpenAPI Certificate Endpoint Implementation**:
  - Added query and upload support for official TP-Link OpenAPI endpoint: `POST /openapi/v1/{omadacId}/system/setting/certificate` with `cerName` query/multipart parameter.
  - Automatically generates combined `.pem` (fullchain + private key) and PKCS#12 `.pfx` bundles to support all Omada certificate storage formats.
  - Added `GET /openapi/v1/{omadacId}/system/setting/certificate` pre-check to inspect the active controller certificate status.

## [1.1.3] - 2026-08-30

### Added
- **Version Display in Banners**: Included add-on version (`vX.Y.Z`) in the start, stop, and renewal cycle log banners.
- Added `/etc/addon_config.yaml` to container image for reliable local version inspection.

### Fixed
- **Explicit Web API Credentials Notice**: Added clear error logging explaining that Omada SDN OpenAPI does not support controller SSL certificate uploads (Error `-1600 Unsupported request path`), and that configuring the Omada administrator `username` and `password` is required to deploy certificates via the Web Management API.
- Expanded candidate Web API upload endpoints (`/api/v2/maintenance/customcert`, `/api/v2/ssl/customcert`, etc.) and multi-port support.

## [1.1.2] - 2026-08-30

### Added
- **Automatic Local Timezone Detection**: Container now automatically detects and adopts the local timezone from Home Assistant Supervisor (`http://supervisor/core/info` / `homeassistant_api: true`) or custom `timezone` configuration option, ensuring all logs match local system time instead of UTC.
- Added `tzdata` package to image build.

### Fixed
- **Omada SSL Certificate Upload Fallback**: Omada OpenAPI specification natively delegates controller-level SSL maintenance to session-based Web APIs. If the controller returns `-1600 Unsupported request path` during OpenAPI upload, the deployment seamlessly falls back to Web API session authentication (`/api/v2/login`) to complete the certificate installation.

## [1.1.1] - 2026-08-30

### Fixed
- Updated SSL certificate upload routes in `deploy_omada.py` to automatically include OpenAPI port 443 routes alongside port 8043 routes.
- Added candidate endpoint structures (`/{omadacId}/openapi/v1/...`, `/openapi/v1/{omadacId}/...`, `/openapi/v1/system/ssl`, etc.) to match TP-Link OpenAPI standards.

## [1.1.0] - 2026-08-30

### Fixed
- Added dual-port probing for OpenAPI: Omada Controller hosts OpenAPI on port `443` (as designated in *Interface Access Address*) while management UI is on `8043`. The add-on now automatically tests both ports.
- Enhanced detailed error logging with exact error messages and codes returned by Omada.

## [1.0.9] - 2026-08-30

### Fixed
- Fixed Omada OpenAPI authentication error handling and broadened endpoint matrix to cover both standalone and global controller setups.
- Added graceful fallback to username/password authentication if OpenAPI is not enabled in controller settings.
- Cleaned up noisy repetitive warnings during discovery attempts.

## [1.0.8] - 2026-08-30

### Fixed
- **Persistent Certificate Storage**: Moved Certbot configuration, certificates, and work directories to Home Assistant persistent storage (`/data/letsencrypt`, `/data/letsencrypt-work`, `/data/letsencrypt-log`).
- **Prevent Unnecessary Certificate Requests**: With `--keep-until-expiring`, `--expand`, and persistent `/data`, Certbot now reuses existing certificates and only renews them when within the 30-day expiration window or when domain names change.
- **Smart Omada Deployment**: Tracks hash of deployed certificate in `/data/last_deployed_cert_hash` to avoid uploading the same certificate repeatedly on restart/scheduled checks.

## [1.0.7] - 2026-08-30

### Fixed
- Updated Omada OpenAPI token authentication according to TP-Link Northbound API Specification Section 2.3.1 (Client Credentials Mode).
- Endpoint now explicitly targets `POST /openapi/authorize/token?grant_type=client_credentials` with payload `{"omadacId": "...", "client_id": "...", "client_secret": "..."}`.

## [1.0.6] - 2026-08-30

### Added
- Formatted timestamped logging (`YYYY-MM-DD HH:MM:SS [LEVEL]`) across all shell script outputs to match the Python script log format.
- Clear and structured START and STOP visual banners for the service startup, shutdown, and renewal cycles.
- Signal trapping (`SIGTERM`, `SIGINT`, `SIGHUP`) to ensure a clean STOP banner is printed when the add-on is stopped or restarted.

## [1.0.5] - 2026-08-30

### Fixed
- Fixed Omada OpenAPI error `-44116` ("Open API Authorized failed, please check whether the input parameters are legal") by adding support for HMAC-SHA256 timestamped signatures, `appKey`/`appSecret` pairings, and GET-based token authorization formats.

## [1.0.4] - 2026-08-30

### Added
- Multi-variant OpenAPI authentication payload formats (`appId`, `app_id`, `client_id`, `appSecret`, `secret`).
- Automatic binding of auto-discovered Omada Controller ID (`omadacId`).
- Detailed error reporting and logging for Omada API responses.

### Changed
- Removed required manual `omadac_id` field from configuration options since it is discovered automatically.

## [1.0.3] - 2026-08-30

### Fixed
- Fixed s6-overlay PID 1 permission issue by setting `init: false` in `config.yaml`.

## [1.0.2] - 2026-08-30

### Added
- Support for Omada OpenAPI Application Client authentication (Client ID & Client Secret).
- Option to save certificates into a custom `/ssl/` subdirectory (`ssl_subdir`, defaulting to `omada`) to prevent overwriting Home Assistant's default certificates.

## [1.0.1] - 2026-08-30

### Fixed
- Fixed base image resolution by using `ghcr.io/home-assistant/{arch}-base:latest`.
- Added missing Python and Certbot dependency packages.

## [1.0.0] - 2026-08-30

### Added
- Initial release of the Home Assistant Add-on.
- Support for Let's Encrypt certificates via Certbot and Cloudflare DNS-01 challenge.
- Multi-architecture support (`aarch64`, `amd64`, `armhf`, `armv7`, `i386`).
- Automatic deployment to TP-Link Omada Controller (v4 and v5).
- Automatic export to Home Assistant `/ssl` directory.
- Periodic renewal daemon.
