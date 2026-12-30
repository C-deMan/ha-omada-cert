# Home Assistant Add-on: Omada & Cloudflare SSL Certificate Manager

[![Home Assistant Add-on](https://img.shields.io/badge/Home%20Assistant-Add--on-blue.svg)](https://www.home-assistant.io/addons/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A Home Assistant Supervisor Add-on to automatically issue, renew, and deploy Let's Encrypt SSL certificates using the Cloudflare DNS-01 challenge. It deploys certificates directly to your **TP-Link Omada Controller** (OC200, OC300, OC400, or Software Controller) and exports them to Home Assistant's `/ssl` storage.

---

## Tested & Verified Compatibility

| Component | Supported / Verified Versions |
|---|---|
| **TP-Link Omada SDN Controller** | v4, v5, and **v6** *(verified on v6.3.0 & v6.4.0.57)* |
| **Omada Hardware / Software** | **OC200 v1.0** *(verified up to firmware `1.43.14`)*, OC300, OC400, and Software Controller |
| **Home Assistant** | Home Assistant OS / Supervisor **2026.x** (`aarch64`, `amd64`) |

---

## Highlights

- **DNS-01 Challenge (No Open Ports / No Public Private IPs)**: Uses Cloudflare DNS-01 validation — no port 80/443 forwarding required, supports wildcard certificates (`*.yourdomain.com`), and works cleanly with local/split-horizon DNS without exposing private LAN IPs in Cloudflare.
- **2048-bit RSA PKCS#1 Encryption**: Automatically generates and converts keys to standard unencrypted RSA PKCS#1 format required by TP-Link Omada Controllers.
- **Omada Web API v2 Deployment**: Authenticates with a local Omada admin account to upload `fullchain.pem` and `privkey.pem`, activate the certificate, verify live TLS, and optionally reboot the controller (`reboot_on_update`). Also retains legacy OpenAPI v1 fallback.
- **Interactive Ingress Web Dashboard**: Live web UI inside Home Assistant with **Check & Sync Now**, **Force Renew**, **Clear Log File**, **Copy Output / Logs**, and auto-refreshing daemon activity logs.
- **Configurable Schedule Frequency**: Schedule checks `daily`, `weekly`, or `monthly` at your chosen time.
- **Home Assistant `/ssl` Export**: Copies `fullchain.pem`, `privkey.pem`, `cert.pem`, and `chain.pem` into `/ssl/<ssl_subdir>` for Home Assistant Core or other add-ons.

---

## Quick Start

[![Open your Home Assistant instance and show the add-on store with a specific repository URL pre-filled.](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2FC-deMan%2Fha-omada-cert)

### 1. Add Repository to Home Assistant

Click the badge above or manually in Home Assistant:
1. Go to **Settings** -> **Add-ons** -> **Add-on Store**.
2. Click the three dots in the upper right -> **Repositories**.
3. Add this URL:
   ```text
   https://github.com/C-deMan/ha-omada-cert
   ```
4. Reload the store, select **Omada & Cloudflare SSL Certificate Manager**, and click **Install**.

### 2. Configure Add-on

Under the add-on's **Configuration** tab, specify your domains, Cloudflare API token, and Omada local admin credentials:

```yaml
domains:
  - "omada.yourdomain.com"
cloudflare_api_token: "YOUR_CLOUDFLARE_API_TOKEN"
letsencrypt_email: "admin@yourdomain.com"
copy_to_ha_ssl: true
ssl_subdir: "omada"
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

> **Note:** Hardware controllers (OC200/OC300/OC400) typically use port `443` (`https://192.168.1.1`), while Software Controllers typically use port `8043` (`https://192.168.1.1:8043`). Use a dedicated local Omada administrator account with **2FA disabled**.

### 3. Start Add-on

Click **Start** and check the **Logs** tab (or open the **Web UI** via Ingress) to verify certificate issuance and deployment.

---

## Creating the Cloudflare API Token

To allow Let's Encrypt / Certbot to complete the DNS-01 challenge (creating temporary `_acme-challenge` TXT records), create a custom token in Cloudflare:

1. Log in to your [Cloudflare Dashboard](https://dash.cloudflare.com/profile/api-tokens) and go to **My Profile** -> **API Tokens**.
2. Click **Create Token**, then scroll to the bottom and click **Create Custom Token** -> **Get started**.
3. **Token name**: Choose a descriptive name (e.g., `homeassistant omada`).
4. **Permissions**:
   - Add permission 1: **`Zone`** | **`DNS`** | **`Edit`** *(Required to add and remove DNS challenge TXT records)*
   - Add permission 2 (click *+ Add more*): **`Zone`** | **`Zone`** | **`Read`** *(Recommended to resolve Zone IDs)*
5. **Zone Resources**:
   - **`Include`** | **`Specific zone`** | Select your domain (e.g., `yourdomain.com`), or choose **`All zones`**.
6. **Client IP Address Filtering** & **TTL**: Leave blank (default).
7. Click **Continue to summary** -> **Create Token**.
8. Copy the generated token string into the add-on's `cloudflare_api_token` field.

---

## Documentation

For the full configuration reference, Omada local admin setup, and split-horizon DNS tips, see [DOCS.md](DOCS.md).

## License

[MIT](LICENSE)
