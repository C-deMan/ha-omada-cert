# Home Assistant Add-on: Omada & Cloudflare SSL Certificate Manager

Automatically issue and renew Let's Encrypt certificates using the Cloudflare DNS-01 challenge, then deploy them to your **TP-Link Omada Controller** (OC200, OC300, OC400, or Software Controller) and Home Assistant's `/ssl` directory.

## Supported & Verified Versions

- **TP-Link Omada SDN Controller:** v4, v5, and **v6** (verified on **v6.3.0** and **v6.4.0.57**)
- **Omada Hardware / Software:** **OC200 v1.0** (verified up to firmware `1.43.14`), OC300, OC400, and Software Controller
- **Home Assistant:** Home Assistant OS / Supervisor **2026.x** (`aarch64` and `amd64`)

## Features

- **Let's Encrypt via Cloudflare DNS-01:** Issue browser-trusted single-domain, multi-domain, or wildcard SSL certificates without opening inbound ports (80/443) or publishing private LAN IP addresses in public Cloudflare DNS.
- **Automatic Renewal & Smart Sync:** Checks on startup and on your configured schedule; skips re-uploading when Omada's live TLS certificate already matches the local certificate.
- **Full Omada Web API v2 Deployment:** Uploads `fullchain.pem` (with leaf `cert.pem` fallback) and 2048-bit RSA PKCS#1 private key, enables/commits HTTPS certificate settings, verifies live TLS, and optionally reboots the controller if required to activate the new certificate.
- **Home Assistant `/ssl` Export:** Copies `fullchain.pem`, `privkey.pem`, `cert.pem`, and `chain.pem` to `/ssl/<ssl_subdir>` for other add-ons or Home Assistant Core.
- **Ingress Web Dashboard:** Check status, trigger manual sync or forced renewal, inspect auto-refreshing daemon logs, and copy log output directly inside Home Assistant.

## Installation

1. In Home Assistant, navigate to **Settings** -> **Add-ons** -> **Add-on Store**.
2. Click the three dots (top-right) -> **Repositories**.
3. Add the repository URL:
   ```text
   https://github.com/C-deMan/ha-omada-cert
   ```
4. Find **Omada & Cloudflare SSL Certificate Manager** in the store and click **Install**.

## Configuration

Navigate to the add-on's **Configuration** tab:

```yaml
domains:
  - omada.yourdomain.com
cloudflare_api_token: YOUR_CLOUDFLARE_API_TOKEN
letsencrypt_email: admin@yourdomain.com
copy_to_ha_ssl: true
ssl_subdir: omada
timezone: ""
schedule_frequency: "daily"
schedule_time: "03:00"
omada:
  enabled: true
  url: "https://192.168.1.1"
  username: "YOUR_OMADA_USERNAME"
  password: "YOUR_OMADA_PASSWORD"
  reboot_on_update: true
  verify_ssl: false
```

### Configuration Options

| Option | Type | Required | Description |
|---|---|---|---|
| `domains` | list | **Yes** | Domain names to include in the certificate (e.g., `omada.yourdomain.com`, `*.local.yourdomain.com`). |
| `cloudflare_api_token` | string | **Yes** | Cloudflare API Token with `Zone:DNS:Edit` permission. |
| `letsencrypt_email` | string | **Yes** | Email address for Let's Encrypt registration and expiry notifications. |
| `copy_to_ha_ssl` | boolean | No | Copies certificate files to `/ssl/` on Home Assistant (default: `true`). |
| `ssl_subdir` | string | No | Subdirectory inside `/ssl/` to prevent overwriting Home Assistant's default certificates (default: `omada`). |
| `timezone` | string | No | Custom timezone (e.g., `Europe/Amsterdam`). If blank, automatically detected from Home Assistant. |
| `schedule_frequency` | string | No | Check frequency: `daily`, `weekly` (Sundays), or `monthly` (1st of month). Default: `daily`. |
| `schedule_time` | string | No | Maintenance check time in 24h format (e.g., `03:00`). Default: `03:00`. |
| `omada.enabled` | boolean | **Yes** | Set to `true` to deploy certificates to Omada Controller automatically. |
| `omada.url` | string | Conditional | URL of your Omada Controller (e.g., `https://192.168.1.1` for OC200/OC300 on port 443, or `https://192.168.1.1:8043` for Software Controller). |
| `omada.username` | string | Recommended | Local Omada Administrator username for Web API v2 (full upload, activation & optional reboot). |
| `omada.password` | string | Recommended | Local Omada Administrator password for Web API v2. |
| `omada.reboot_on_update` | boolean | No | Reboots the Omada Controller after a new certificate is uploaded and enabled if live TLS has not switched over yet (default: `true`). |
| `omada.verify_ssl` | boolean | No | Set to `false` if your Omada controller uses a self-signed certificate or is reached by IP address (default: `false`). |
| `omada.client_id` | string | Optional (Legacy) | Legacy OpenAPI Application Client ID (only used as fallback if `username`/`password` are not set). |
| `omada.client_secret` | string | Optional (Legacy) | Legacy OpenAPI Application Client Secret. |
| `omada.omadac_id` | string | No | Controller ID (automatically discovered via `/api/info` if omitted). |

### Setting up an Omada Local Admin Account (Recommended — Web API v2)

Omada's public OpenAPI does not allow committing/activating HTTPS certificates on all controller versions. Using a dedicated local admin account via **Web API v2** enables full end-to-end automation (upload, activation, and optional reboot):

1. In your Omada Controller web interface, switch to **Global View** -> **Account** (or **Settings** -> **Admins**).
2. Create a dedicated **Local Administrator** account (e.g., `ha-cert-bot`) with Administrator privileges.
3. Ensure **2FA / MFA is disabled** for this dedicated automation account.
4. Enter the `username` and `password` under `omada:` in the add-on configuration.

### Split-Horizon / Local DNS Tip

With Cloudflare **DNS-01**, you do **not** need to create public `A` records pointing to your internal LAN IPs (`192.168.x.x`) in Cloudflare:
- Certbot only creates a temporary `_acme-challenge` TXT record in Cloudflare to prove domain ownership, then deletes it.
- Resolve `omada.local.yourdomain.com` to your controller's private IP solely on your local router / LAN DNS server, while keeping public Cloudflare DNS free of internal IPs.

### Creating the Cloudflare API Token

1. Log in to your [Cloudflare Dashboard](https://dash.cloudflare.com/profile/api-tokens) and go to **My Profile** -> **API Tokens**.
2. Click **Create Token**, then scroll to **Create Custom Token** -> click **Get started**.
3. **Token name**: Give it a name like `homeassistant omada`.
4. **Permissions**:
   - Permission 1: **`Zone`** -> **`DNS`** -> **`Edit`**
   - Click **`+ Add more`**
   - Permission 2: **`Zone`** -> **`Zone`** -> **`Read`**
5. **Zone Resources**:
   - **`Include`** -> **`Specific zone`** -> select your domain (e.g., `yourdomain.com`), or select **`All zones`**.
6. **Client IP Address Filtering** and **TTL**: Leave as default (blank).
7. Click **Continue to summary** -> **Create Token**.
8. Copy the generated token into the `cloudflare_api_token` field in the add-on configuration.
