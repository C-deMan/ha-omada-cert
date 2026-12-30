#!/usr/bin/env python3
"""
Deploy SSL certificates to TP-Link Omada Controller (OC200, OC300, and Software Controller)
using Omada Web API v2 (local admin username/password) with optional OpenAPI v1 fallback.
"""

import sys
import os
import json
import time
import logging
import ssl
import socket
import subprocess
from urllib.parse import urlparse
import urllib3
import requests

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger("omada_ssl")


def get_cert_details_file(cert_path):
    """Parse SHA256 fingerprint, subject, and notAfter from a local PEM certificate."""
    try:
        proc = subprocess.run(
            ["openssl", "x509", "-in", cert_path, "-noout", "-fingerprint", "-sha256", "-enddate", "-subject"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True
        )
        info = {}
        for line in proc.stdout.strip().split("\n"):
            if "=" in line:
                k, v = line.split("=", 1)
                info[k.strip().lower()] = v.strip()
        return info
    except Exception as exc:
        logger.debug(f"Could not read local certificate details: {exc}")
        return {}


def get_live_tls_cert_details(host, port, sni_hostname=None):
    """Retrieve SHA256 fingerprint, subject, and notAfter from the server's live TLS connection."""
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, int(port)), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=sni_hostname if sni_hostname else None) as ssock:
                der_cert = ssock.getpeercert(binary_form=True)
                if not der_cert:
                    return None
                pem_cert = ssl.DER_cert_to_PEM_cert(der_cert)
                proc = subprocess.run(
                    ["openssl", "x509", "-noout", "-fingerprint", "-sha256", "-enddate", "-subject"],
                    input=pem_cert,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=True
                )
                info = {}
                for line in proc.stdout.strip().split("\n"):
                    if "=" in line:
                        k, v = line.split("=", 1)
                        info[k.strip().lower()] = v.strip()
                return info
    except Exception as exc:
        logger.debug(f"Could not connect via TLS to {host}:{port} (SNI={sni_hostname}): {exc}")
        return None


def get_controller_info(session, base_url):
    """Retrieve Omada Controller ID (omadacId) and metadata."""
    info_endpoints = [
        f"{base_url}/openapi/v1/info",
        f"{base_url}/api/info"
    ]
    for url in info_endpoints:
        try:
            response = session.get(url, timeout=10)
            if response.status_code == 200:
                data = response.json()
                if data.get("errorCode") == 0 and "result" in data:
                    res = data["result"]
                    cid = res.get("omadacId") or res.get("controllerId")
                    ctrl_ver = res.get("controllerVer") or res.get("apiVer")
                    if cid:
                        ver_suffix = f", version={ctrl_ver}" if ctrl_ver else ""
                        logger.info(f"Connected to Controller ID [{cid}{ver_suffix}] via {url}")
                        return cid
        except Exception as exc:
            logger.debug(f"Could not fetch {url}: {exc}")
    return None


def authenticate_openapi(session, base_url, client_id, client_secret, omadac_id=None):
    """Authenticate with Omada OpenAPI using client_credentials grant type."""
    logger.info("Authenticating with Omada Controller via OpenAPI Application Client...")

    # Omada OpenAPI is primarily hosted on port 443; fallback to 8043
    base_urls = []
    if ":443" in base_url:
        base_urls = [base_url, base_url.replace(":443", ":8043")]
    elif ":8043" in base_url:
        base_urls = [base_url.replace(":8043", ":443"), base_url]
    else:
        base_urls = [f"{base_url}:443", f"{base_url}:8043", base_url]

    token_urls = []
    for b_url in base_urls:
        token_urls.append(f"{b_url}/openapi/authorize/token?grant_type=client_credentials")

    payloads = [
        {"omadacId": omadac_id, "client_id": client_id, "client_secret": client_secret},
        {"client_id": client_id, "client_secret": client_secret, "grant_type": "client_credentials"}
    ]

    for url in token_urls:
        for payload in payloads:
            current_payload = {k: v for k, v in payload.items() if v is not None}
            try:
                res = session.post(url, json=current_payload, timeout=10)
                if res.status_code == 200:
                    data = res.json()
                    if data.get("errorCode") == 0:
                        result = data.get("result", {})
                        token = (
                            result.get("accessToken")
                            or result.get("token")
                            or result.get("access_token")
                        )
                        active_omadac_id = result.get("omadacId") or omadac_id
                        if token:
                            logger.info(f"OpenAPI Access Token acquired successfully via [POST {url}]")
                            return token, active_omadac_id
                    else:
                        logger.debug(f"OpenAPI token response at {url}: {data.get('msg')} (code {data.get('errorCode')})")
            except Exception as exc:
                logger.debug(f"OpenAPI connection error at {url}: {exc}")

    return None, omadac_id


def get_openapi_certificate_info(session, base_urls, token, omadac_id):
    """Retrieve active certificate details from Omada OpenAPI."""
    if not omadac_id:
        return None

    headers = {"Authorization": f"AccessToken={token}"}
    for b_url in base_urls:
        url = f"{b_url}/openapi/v1/{omadac_id}/system/setting/certificate"
        try:
            res = session.get(url, headers=headers, timeout=10)
            if res.status_code == 200:
                data = res.json()
                if data.get("errorCode") == 0:
                    result = data.get("result", {})
                    logger.info(f"Certificate query successful via [GET {url}] -> {result}")
                    return result
        except Exception as exc:
            logger.debug(f"Error querying certificate info from {url}: {exc}")
    return None


def enable_openapi_certificate(session, base_urls, token, omadac_id, cer_name="cert.pem", key_name="privkey.pem", cer_type="PEM", cer_id=None, key_id=None):
    """
    Commit and apply the certificate in Omada controller settings (equivalent to pressing 'Save' in the Web UI).
    """
    if not omadac_id:
        return False

    logger.info("Committing and applying SSL certificate settings in Omada Controller...")
    headers = {"Authorization": f"AccessToken={token}", "Content-Type": "application/json"}

    cert_obj = {
        "enable": True,
        "cerType": cer_type,
        "cerName": cer_name,
        "keyName": key_name
    }
    if cer_id:
        cert_obj["cerId"] = cer_id
    if key_id:
        cert_obj["keyId"] = key_id

    payloads = [
        {"certificate": cert_obj},
        cert_obj,
        {"enable": True}
    ]

    candidate_routes = []
    for b_url in base_urls:
        candidate_routes.extend([
            (session.patch, "PATCH", f"{b_url}/openapi/v1/{omadac_id}/system/setting"),
            (session.put, "PUT", f"{b_url}/openapi/v1/{omadac_id}/system/setting"),
            (session.patch, "PATCH", f"{b_url}/openapi/v1/{omadac_id}/controller/setting"),
            (session.put, "PUT", f"{b_url}/openapi/v1/{omadac_id}/controller/setting"),
            (session.patch, "PATCH", f"{b_url}/openapi/v1/{omadac_id}/setting/controller"),
            (session.put, "PUT", f"{b_url}/openapi/v1/{omadac_id}/setting/controller"),
            (session.patch, "PATCH", f"{b_url}/openapi/v1/{omadac_id}/system/setting/https-certificate"),
            (session.put, "PUT", f"{b_url}/openapi/v1/{omadac_id}/system/setting/https-certificate"),
            (session.patch, "PATCH", f"{b_url}/openapi/v1/{omadac_id}/system/setting/certificate/enable"),
            (session.post, "POST", f"{b_url}/openapi/v1/{omadac_id}/cmd/apply-certificate"),
        ])

    # Probe GET on parent settings routes to aid diagnostics if enabling fails
    for b_url in base_urls[:1]:
        for probe_path in [f"{b_url}/openapi/v1/{omadac_id}/system/setting", f"{b_url}/openapi/v1/{omadac_id}/controller/setting"]:
            try:
                probe_res = session.get(probe_path, headers=headers, timeout=10)
                if probe_res.status_code == 200:
                    probe_data = probe_res.json()
                    if probe_data.get("errorCode") == 0 and isinstance(probe_data.get("result"), dict):
                        logger.info(f"Settings probe [GET {probe_path}] keys: {sorted(probe_data['result'].keys())}")
            except Exception as exc:
                logger.debug(f"Settings probe failed at {probe_path}: {exc}")

    detailed_errors = []
    unsupported_routes = []

    for method, mname, url in candidate_routes:
        for payload in payloads:
            try:
                res = method(url, headers=headers, json=payload, timeout=10)
                if res.status_code == 200:
                    data = res.json()
                    err_code = data.get("errorCode")
                    if err_code == 0:
                        logger.info(f"Custom certificate successfully committed & applied via [{mname} {url}] -> {payload}!")
                        return True
                    if err_code == -1600:
                        unsupported_routes.append(f"{mname} {url}")
                        break
                    err_summary = f"{mname} {url} -> errorCode={err_code}, msg={data.get('msg')}"
                    logger.debug(f"Apply response: {err_summary}")
                    if err_summary not in detailed_errors and len(detailed_errors) < 10:
                        detailed_errors.append(err_summary)
                else:
                    err_summary = f"{mname} {url} -> HTTP {res.status_code}"
                    logger.debug(f"Apply response: {err_summary}")
                    if err_summary not in detailed_errors and len(detailed_errors) < 10:
                        detailed_errors.append(err_summary)
                    if res.status_code in (404, 405):
                        break
            except Exception as exc:
                logger.debug(f"Exception enabling certificate at {url}: {exc}")
                break

    if detailed_errors:
        logger.error("Failed to enable/commit SSL certificate on Omada Controller. API error responses:")
        for err in detailed_errors:
            logger.error(f"  - {err}")
    elif unsupported_routes:
        logger.error(
            f"Omada OpenAPI returned -1600 (Unsupported request path) for all {len(unsupported_routes)} enable routes "
            f"(first 5: {', '.join(unsupported_routes[:5])})."
        )
    else:
        logger.error("Failed to enable/commit SSL certificate on Omada Controller (no valid API responses received).")
    return False


def upload_openapi_cert_and_key(session, base_urls, token, omadac_id, cert_path, _key_path, cert_bytes, key_bytes, combined_pem_bytes):
    """Upload SSL Certificate and Private Key via Omada OpenAPI."""
    headers = {"Authorization": f"AccessToken={token}"}

    cert_urls = [f"{b_url}/openapi/v1/{omadac_id}/system/setting/certificate" for b_url in base_urls if omadac_id]
    key_urls = [f"{b_url}/openapi/v1/{omadac_id}/system/setting/ssl-key" for b_url in base_urls if omadac_id]

    cert_uploaded = False
    key_uploaded = False
    uploaded_cert_name = "fullchain.pem"

    # 1. Upload SSL Certificate (prefer fullchain.pem for complete TLS chain; fallback to leaf cert.pem)
    cert_candidates = [("fullchain.pem", cert_bytes)]
    cert_leaf_path = cert_path.replace("fullchain.pem", "cert.pem")
    if cert_leaf_path != cert_path and os.path.exists(cert_leaf_path):
        with open(cert_leaf_path, "rb") as clf:
            cert_candidates.append(("cert.pem", clf.read()))

    for upload_name, upload_bytes in cert_candidates:
        for c_url in cert_urls:
            try:
                logger.info(f"Uploading SSL Certificate ({upload_name}) via [POST {c_url}]...")
                files = {"file": (upload_name, upload_bytes, "application/x-pem-file")}
                params = {"cerName": upload_name}
                data = {"cerName": upload_name}
                res = session.post(c_url, headers=headers, params=params, data=data, files=files, timeout=30)
                if res.status_code == 200:
                    res_json = res.json()
                    if res_json.get("errorCode") == 0:
                        logger.info(f"SSL Certificate ({upload_name}) successfully uploaded via [POST {c_url}]!")
                        cert_uploaded = True
                        uploaded_cert_name = upload_name
                        break
                    logger.warning(f"Certificate upload response at {c_url} ({upload_name}): {res_json.get('msg')} (code {res_json.get('errorCode')})")
            except Exception as exc:
                logger.debug(f"Exception uploading certificate to {c_url}: {exc}")
        if cert_uploaded:
            break

    # 2. Upload RSA Private Key (privkey.pem)
    for k_url in key_urls:
        try:
            logger.info(f"Uploading RSA Private Key (privkey.pem) via [POST {k_url}]...")
            files = {"file": ("privkey.pem", key_bytes, "application/x-pem-file")}
            params = {"keyName": "privkey.pem"}
            data = {"keyName": "privkey.pem"}
            res = session.post(k_url, headers=headers, params=params, data=data, files=files, timeout=30)
            if res.status_code == 200:
                res_json = res.json()
                if res_json.get("errorCode") == 0:
                    logger.info(f"RSA Private Key successfully uploaded via [POST {k_url}]!")
                    key_uploaded = True
                    break
                logger.warning(f"SSL Key upload response at {k_url}: {res_json.get('msg')} (code {res_json.get('errorCode')})")
        except Exception as exc:
            logger.debug(f"Exception uploading key to {k_url}: {exc}")

    if cert_uploaded and key_uploaded:
        # Fetch newly created cerId & keyId to commit exact configuration
        time.sleep(1)
        staged_cert = get_openapi_certificate_info(session, base_urls, token, omadac_id)
        cer_id = staged_cert.get("cerId") if staged_cert else None
        key_id = staged_cert.get("keyId") if staged_cert else None

        enabled = enable_openapi_certificate(
            session, base_urls, token, omadac_id,
            cer_name=uploaded_cert_name, key_name="privkey.pem", cer_type="PEM",
            cer_id=cer_id, key_id=key_id
        )
        time.sleep(1)
        updated_cert = get_openapi_certificate_info(session, base_urls, token, omadac_id)
        if updated_cert is not None:
            logger.info(f"Final Omada Certificate Status: {updated_cert}")
        is_now_enabled = bool(updated_cert and updated_cert.get("enable") is True)
        if not enabled and not is_now_enabled:
            logger.error(
                "Certificate and key were uploaded, but Omada Controller did not enable/activate the certificate "
                "(enable remains False). Verify OpenAPI permissions ('Global Other Setting Modify') or enable manually in Omada UI."
            )
            return False
        return True

    # Fallback to combined bundle if separate endpoints failed
    for c_url in cert_urls:
        try:
            logger.info(f"Uploading combined certificate bundle via [POST {c_url}]...")
            files = {"file": ("omada_cert.pem", combined_pem_bytes, "application/x-pem-file")}
            params = {"cerName": "omada_cert.pem"}
            data = {"cerName": "omada_cert.pem"}
            res = session.post(c_url, headers=headers, params=params, data=data, files=files, timeout=30)
            if res.status_code == 200:
                res_json = res.json()
                if res_json.get("errorCode") == 0:
                    logger.info(f"Combined certificate bundle uploaded via [POST {c_url}]!")
                    enabled = enable_openapi_certificate(session, base_urls, token, omadac_id, cer_name="omada_cert.pem", cer_type="PEM")
                    if not enabled:
                        logger.error("Combined certificate bundle uploaded, but enabling the certificate failed.")
                        return False
                    return True
        except Exception as exc:
            logger.debug(f"Exception during bundle upload: {exc}")

    return False


def _build_v2_url(web_url, omadac_id, path):
    """Build an Omada Web API v2 URL with or without omadacId prefix."""
    prefix = f"/{omadac_id}" if omadac_id else ""
    return f"{web_url}{prefix}/api/v2/{path.lstrip('/')}"


def authenticate_web_v2(session, web_urls, username, password, omadac_id=None):
    """Authenticate with Omada Controller internal Web API v2 (session cookie + Csrf-Token)."""
    logger.info("Authenticating with Omada Controller via Web API v2 (local admin)...")
    payload = {"username": username, "password": password}
    headers = {"Content-Type": "application/json"}

    for w_url in web_urls:
        login_urls = [_build_v2_url(w_url, omadac_id, "login")]
        if omadac_id:
            login_urls.append(f"{w_url}/api/v2/login")
        for login_url in login_urls:
            try:
                res = session.post(login_url, json=payload, headers=headers, timeout=15)
                if res.status_code == 200:
                    data = res.json()
                    err_code = data.get("errorCode")
                    if err_code == 0:
                        result = data.get("result", {})
                        token = result.get("token") if isinstance(result, dict) else None
                        if token:
                            logger.info(f"Web API v2 login succeeded via [POST {login_url}]")
                            return token, w_url
                    else:
                        logger.warning(f"Web API v2 login response at {login_url}: {data.get('msg')} (code {err_code})")
                else:
                    logger.debug(f"Web API v2 login HTTP {res.status_code} at {login_url}")
            except Exception as exc:
                logger.debug(f"Web API v2 login error at {login_url}: {exc}")

    return None, None


def logout_web_v2(session, web_url, token, omadac_id=None):
    """Cleanly close the Web API v2 session."""
    try:
        logout_url = _build_v2_url(web_url, omadac_id, "logout")
        session.post(logout_url, headers={"Csrf-Token": token}, timeout=5)
    except Exception:
        pass


def get_web_v2_controller_setting(session, web_url, token, omadac_id=None):
    """Retrieve controller settings (including certificate object) via Web API v2."""
    headers = {"Csrf-Token": token}
    candidate_paths = ["controller/setting", "system/setting/certificate"]
    for path in candidate_paths:
        url = _build_v2_url(web_url, omadac_id, path)
        try:
            res = session.get(url, headers=headers, timeout=15)
            if res.status_code == 200:
                data = res.json()
                if data.get("errorCode") == 0 and isinstance(data.get("result"), dict):
                    result = data["result"]
                    cert_section = result.get("certificate") if "certificate" in result else result
                    logger.info(f"Web API v2 certificate query via [GET {url}] -> {cert_section}")
                    return result, path
                logger.debug(f"Web API v2 GET {url}: {data.get('msg')} (code {data.get('errorCode')})")
        except Exception as exc:
            logger.debug(f"Web API v2 GET error at {url}: {exc}")
    return None, None


def _extract_upload_id(result, primary_key):
    """Extract cerId or keyId from Omada Web API v2 file upload result."""
    if isinstance(result, dict):
        return result.get(primary_key) or result.get("id") or result.get("fileId")
    if isinstance(result, str) and result.strip():
        return result.strip()
    return None


def upload_and_apply_web_v2(session, web_url, token, omadac_id, cert_path, cert_bytes, key_bytes):
    """Upload certificate & RSA key via Web API v2, then enable/commit them in controller settings."""
    headers = {"Csrf-Token": token}
    cert_candidates = [("fullchain.pem", cert_bytes)]
    cert_leaf_path = cert_path.replace("fullchain.pem", "cert.pem")
    if cert_leaf_path != cert_path and os.path.exists(cert_leaf_path):
        with open(cert_leaf_path, "rb") as clf:
            cert_candidates.append(("cert.pem", clf.read()))

    # 1. Upload SSL Certificate
    cer_id = None
    uploaded_cert_name = "fullchain.pem"
    cert_url = _build_v2_url(web_url, omadac_id, "files/controller/certificate")
    for upload_name, upload_bytes in cert_candidates:
        cert_upload_variants = [
            (
                "json-data(cerName)",
                None,
                {
                    "data": (None, json.dumps({"cerName": upload_name}), "application/json"),
                    "file": (upload_name, upload_bytes, "application/x-pem-file"),
                },
            ),
            (
                "json-data(cerName+cerType)",
                None,
                {
                    "data": (None, json.dumps({"cerName": upload_name, "cerType": "PEM"}), "application/json"),
                    "file": (upload_name, upload_bytes, "application/x-pem-file"),
                },
            ),
            (
                "query(cerName)",
                {"cerName": upload_name},
                {"file": (upload_name, upload_bytes, "application/x-pem-file")},
            ),
        ]
        for label, params, files in cert_upload_variants:
            try:
                logger.info(f"Uploading SSL Certificate ({upload_name}, {label}) via [POST {cert_url}]...")
                res = session.post(cert_url, headers=headers, params=params, files=files, timeout=30)
                if res.status_code == 200:
                    data = res.json()
                    if data.get("errorCode") == 0:
                        cer_id = _extract_upload_id(data.get("result"), "cerId")
                        uploaded_cert_name = upload_name
                        logger.info(f"SSL Certificate ({upload_name}) uploaded via Web API v2! cerId={cer_id} (raw={data.get('result')})")
                        break
                    logger.warning(f"Web API v2 cert upload ({upload_name}, {label}): {data.get('msg')} (code {data.get('errorCode')})")
                else:
                    logger.debug(f"Web API v2 cert upload HTTP {res.status_code} ({label})")
            except Exception as exc:
                logger.debug(f"Web API v2 cert upload exception ({label}): {exc}")
        if cer_id is not None:
            break

    if not cer_id:
        logger.error("Failed to upload SSL certificate via Omada Web API v2.")
        return False

    # 2. Upload RSA Private Key
    key_id = None
    key_url = _build_v2_url(web_url, omadac_id, "files/controller/key")
    key_upload_variants = [
        (
            "json-data(keyName)",
            None,
            {
                "data": (None, json.dumps({"keyName": "privkey.pem"}), "application/json"),
                "file": ("privkey.pem", key_bytes, "application/x-pem-file"),
            },
        ),
        (
            "file-only",
            None,
            {"file": ("privkey.pem", key_bytes, "application/x-pem-file")},
        ),
        (
            "query(keyName)",
            {"keyName": "privkey.pem"},
            {"file": ("privkey.pem", key_bytes, "application/x-pem-file")},
        ),
    ]
    for label, params, files in key_upload_variants:
        try:
            logger.info(f"Uploading RSA Private Key (privkey.pem, {label}) via [POST {key_url}]...")
            res = session.post(key_url, headers=headers, params=params, files=files, timeout=30)
            if res.status_code == 200:
                data = res.json()
                if data.get("errorCode") == 0:
                    key_id = _extract_upload_id(data.get("result"), "keyId")
                    logger.info(f"RSA Private Key uploaded via Web API v2! keyId={key_id} (raw={data.get('result')})")
                    break
                logger.warning(f"Web API v2 key upload ({label}): {data.get('msg')} (code {data.get('errorCode')})")
            else:
                logger.debug(f"Web API v2 key upload HTTP {res.status_code} ({label})")
        except Exception as exc:
            logger.debug(f"Web API v2 key upload exception ({label}): {exc}")

    if not key_id:
        logger.error("Failed to upload RSA private key via Omada Web API v2.")
        return False

    # 3. Commit & Enable in Controller Settings
    current_setting, _ = get_web_v2_controller_setting(session, web_url, token, omadac_id)
    cert_obj = {}
    if isinstance(current_setting, dict) and isinstance(current_setting.get("certificate"), dict):
        cert_obj.update(current_setting["certificate"])
    cert_obj.update({
        "enable": True,
        "cerType": "PEM",
        "cerId": cer_id,
        "cerName": uploaded_cert_name,
        "keyId": key_id,
        "keyName": "privkey.pem"
    })

    json_headers = {"Csrf-Token": token, "Content-Type": "application/json"}
    apply_attempts = [
        (session.patch, "PATCH", _build_v2_url(web_url, omadac_id, "controller/setting"), {"certificate": cert_obj}),
        (session.put, "PUT", _build_v2_url(web_url, omadac_id, "controller/setting"), {"certificate": cert_obj}),
        (session.patch, "PATCH", _build_v2_url(web_url, omadac_id, "system/setting/certificate"), cert_obj),
        (session.put, "PUT", _build_v2_url(web_url, omadac_id, "system/setting/certificate"), cert_obj),
    ]

    applied = False
    for method, mname, url, payload in apply_attempts:
        try:
            logger.info(f"Applying HTTPS certificate settings via [{mname} {url}]...")
            res = method(url, headers=json_headers, json=payload, timeout=15)
            if res.status_code == 200:
                data = res.json()
                if data.get("errorCode") == 0:
                    logger.info(f"HTTPS certificate committed & enabled successfully via [{mname} {url}]!")
                    applied = True
                    break
                logger.warning(f"Web API v2 apply at {mname} {url}: {data.get('msg')} (code {data.get('errorCode')})")
            else:
                logger.warning(f"Web API v2 apply HTTP {res.status_code} at {mname} {url}")
        except Exception as exc:
            logger.debug(f"Web API v2 apply exception at {mname} {url}: {exc}")

    if not applied:
        logger.error("Failed to commit/enable certificate settings via Omada Web API v2.")
        return False

    time.sleep(1)
    updated_setting, _ = get_web_v2_controller_setting(session, web_url, token, omadac_id)
    if isinstance(updated_setting, dict):
        final_cert = updated_setting.get("certificate", updated_setting)
        logger.info(f"Final Omada Web API v2 Certificate Status: {final_cert}")
        if isinstance(final_cert, dict) and final_cert.get("enable") is not True:
            logger.error("Omada Controller reported enable != True after applying certificate.")
            return False

    return True


def reboot_web_v2(session, web_url, token, omadac_id=None):
    """Trigger an Omada Controller reboot via Web API v2 so the new TLS certificate takes effect."""
    headers = {"Csrf-Token": token, "Content-Type": "application/json"}
    reboot_paths = ["cmd/reboot", "maintenance/reboot", "controller/reboot"]
    for path in reboot_paths:
        url = _build_v2_url(web_url, omadac_id, path)
        try:
            logger.info(f"Triggering Omada Controller reboot via [POST {url}]...")
            res = session.post(url, headers=headers, json={}, timeout=15)
            if res.status_code == 200:
                data = res.json()
                if data.get("errorCode") == 0:
                    logger.info(f"Omada Controller reboot accepted via [POST {url}] -> {data.get('result')}")
                    return True
                logger.warning(f"Web API v2 reboot response at {url}: {data.get('msg')} (code {data.get('errorCode')})")
            else:
                logger.debug(f"Web API v2 reboot HTTP {res.status_code} at {url}")
        except Exception as exc:
            logger.debug(f"Web API v2 reboot exception at {url}: {exc}")
    logger.warning("Could not trigger automatic Omada Controller reboot via Web API v2. Please reboot the controller manually to activate the new TLS certificate.")
    return False


def execute_deployment(cert_path, key_path, options_file):
    options = {}
    if os.path.exists(options_file):
        try:
            with open(options_file, "r", encoding="utf-8") as f:
                content = f.read().strip()
                if content:
                    options = json.loads(content)
        except Exception as exc:
            logger.error(f"Error parsing options file {options_file}: {exc}")
            return False

    omada_cfg = options.get("omada", {})
    if not omada_cfg.get("enabled", False):
        logger.info("Omada deployment is disabled in add-on options. Skipping.")
        return True

    url = omada_cfg.get("url", "").rstrip("/")
    username = omada_cfg.get("username", "").strip()
    password = omada_cfg.get("password", "").strip()
    reboot_on_update = omada_cfg.get("reboot_on_update", True)
    client_id = omada_cfg.get("client_id", "").strip()
    client_secret = omada_cfg.get("client_secret", "").strip()
    omadac_id = omada_cfg.get("omadac_id", "").strip() or None
    verify_ssl = omada_cfg.get("verify_ssl", False)

    if not url:
        logger.error("Missing required Omada configuration: 'url'.")
        return False

    use_web_v2 = bool(username and password and username != "YOUR_OMADA_USERNAME")
    use_openapi = bool(client_id and client_secret and client_id != "YOUR_OMADA_CLIENT_ID")

    if not use_web_v2 and not use_openapi:
        logger.error("Please configure Omada Web API v2 credentials ('username' and 'password') in add-on options.")
        return False

    if not os.path.exists(cert_path) or not os.path.exists(key_path):
        logger.error(f"Certificate files not found: {cert_path}, {key_path}")
        return False

    if not verify_ssl:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    session = requests.Session()
    session.verify = verify_ssl

    logger.info(f"Connecting to Omada Controller at {url}...")

    parsed_url = urlparse(url)
    host = parsed_url.hostname or url.replace("https://", "").replace("http://", "").split(":")[0]
    port = parsed_url.port or (8043 if ":8043" in url else 443)

    if ":443" in url:
        openapi_urls = [url, url.replace(":443", ":8043")]
        web_urls = [url, url.replace(":443", ":8043")]
    elif ":8043" in url:
        openapi_urls = [url.replace(":8043", ":443"), url]
        web_urls = [url, url.replace(":8043", ":443")]
    else:
        openapi_urls = [url, f"{url}:443", f"{url}:8043"]
        web_urls = [url, f"{url}:443", f"{url}:8043"]

    discovered_id = get_controller_info(session, url)
    if not discovered_id:
        for alt_url in web_urls:
            if alt_url != url:
                discovered_id = get_controller_info(session, alt_url)
                if discovered_id:
                    break
    if discovered_id:
        omadac_id = discovered_id
    elif omadac_id:
        logger.info(f"Using configured Controller ID: {omadac_id}")

    local_cert = get_cert_details_file(cert_path)
    local_fp = local_cert.get("sha256 fingerprint")
    local_expiry = local_cert.get("notafter")
    local_subject = local_cert.get("subject")

    logger.info(f"Local Certificate: Subject={local_subject}, Expires={local_expiry}")

    # Inspect live TLS certificate currently served by Omada Controller
    ports_to_check = [port]
    for p in [443, 8043]:
        if p not in ports_to_check:
            ports_to_check.append(p)

    domains = options.get("domains", [])
    primary_domain = domains[0] if domains else None
    sni_candidates = [primary_domain] if primary_domain else [None]

    live_match = False
    for p in ports_to_check:
        for sni in sni_candidates:
            probed_cert = get_live_tls_cert_details(host, p, sni_hostname=sni)
            if probed_cert:
                logger.info(f"Omada Live TLS Certificate (port {p}, SNI={sni or 'None'}): Subject={probed_cert.get('subject')}, Expires={probed_cert.get('notafter')}")
                if local_fp and probed_cert.get("sha256 fingerprint") == local_fp:
                    live_match = True
                    break
        if live_match:
            break

    # Load certificate and convert private key to RSA PKCS#1 format
    with open(cert_path, "rb") as cf:
        cert_bytes = cf.read()

    try:
        rsa_proc = subprocess.run(
            ["openssl", "rsa", "-in", key_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True
        )
        key_bytes = rsa_proc.stdout
        logger.info("Validated private key format: RSA PKCS#1 format.")
    except Exception as exc:
        logger.warning(f"Could not convert key to traditional RSA format (openssl rsa): {exc}. Using raw file.")
        with open(key_path, "rb") as kf:
            key_bytes = kf.read()

    if use_web_v2:
        token, active_web_url = authenticate_web_v2(session, web_urls, username, password, omadac_id)
        if not token:
            logger.error("Failed to authenticate with Omada Web API v2. Verify local admin username/password (ensure 2FA is disabled for this account).")
            return False

        try:
            current_setting, _ = get_web_v2_controller_setting(session, active_web_url, token, omadac_id)
            cert_section = None
            if isinstance(current_setting, dict):
                cert_section = current_setting.get("certificate", current_setting)
            is_enabled = bool(isinstance(cert_section, dict) and cert_section.get("enable") is True)

            if live_match and (is_enabled or cert_section is None):
                logger.info("Omada Controller is already active with the valid, matching certificate. No upload required.")
                return True

            logger.info(
                f"Omada Controller certificate needs updating "
                f"(live_match={live_match}, enable={is_enabled}). Proceeding with Web API v2 upload & activation..."
            )

            uploaded = upload_and_apply_web_v2(session, active_web_url, token, omadac_id, cert_path, cert_bytes, key_bytes)
            if not uploaded:
                return False

            logger.info("Omada SSL certificate and RSA private key uploaded and enabled successfully via Web API v2.")
            time.sleep(2)
            verified_live = False
            for p in ports_to_check:
                probed_cert = get_live_tls_cert_details(host, p, sni_hostname=primary_domain)
                if probed_cert and local_fp and probed_cert.get("sha256 fingerprint") == local_fp:
                    logger.info(f"Verified live TLS certificate on port {p} now matches the renewed local certificate.")
                    verified_live = True
                    break

            if not verified_live:
                if reboot_on_update:
                    logger.info("Live TLS probe still shows previous certificate. Rebooting Omada Controller to activate the updated certificate...")
                    reboot_web_v2(session, active_web_url, token, omadac_id)
                else:
                    logger.warning(
                        "Certificate was uploaded and enabled, but live TLS probe does not yet serve the new certificate "
                        "and 'reboot_on_update' is disabled. Restart Omada Controller manually to activate it."
                    )

            if local_fp and verified_live:
                try:
                    with open("/data/last_deployed_cert_fingerprint", "w") as f:
                        f.write(local_fp)
                except Exception:
                    pass
            return True
        finally:
            logout_web_v2(session, active_web_url, token, omadac_id)

    # OpenAPI v1 fallback (when username/password are not configured)
    logger.warning("Using legacy OpenAPI v1 fallback. Configure omada.username and omada.password to enable Web API v2 full activation.")
    token, omadac_id = authenticate_openapi(session, url, client_id, client_secret, omadac_id)
    if not token:
        logger.error("Failed to authenticate with Omada OpenAPI. Please check client_id and client_secret.")
        return False

    existing_cert = get_openapi_certificate_info(session, openapi_urls, token, omadac_id)
    is_enabled = bool(existing_cert and existing_cert.get("enable") is True)
    if live_match and (is_enabled or existing_cert is None):
        logger.info("Omada Controller is already active with the valid, matching certificate. No upload required.")
        return True

    if existing_cert is not None:
        logger.info(
            f"Omada Controller certificate needs updating "
            f"(live_match={live_match}, enable={is_enabled}, cerType={existing_cert.get('cerType')}). "
            f"Proceeding with upload..."
        )
    else:
        logger.info("Omada Controller certificate needs updating (live TLS does not match local cert). Proceeding with upload...")

    combined_pem_bytes = cert_bytes.rstrip() + b"\n" + key_bytes.lstrip()
    uploaded = upload_openapi_cert_and_key(session, openapi_urls, token, omadac_id, cert_path, key_path, cert_bytes, key_bytes, combined_pem_bytes)
    if uploaded:
        logger.info("Omada SSL certificate and RSA private key uploaded and enabled successfully via OpenAPI.")
        time.sleep(2)
        verified_live = False
        for p in ports_to_check:
            probed_cert = get_live_tls_cert_details(host, p, sni_hostname=primary_domain)
            if probed_cert and local_fp and probed_cert.get("sha256 fingerprint") == local_fp:
                logger.info(f"Verified live TLS certificate on port {p} now matches the renewed local certificate.")
                verified_live = True
                break
        if not verified_live:
            logger.warning(
                "Certificate was uploaded and enabled, but live TLS probe does not yet serve the new certificate. "
                "Omada Controller may require a restart to activate the updated TLS certificate."
            )
        if local_fp and verified_live:
            try:
                with open("/data/last_deployed_cert_fingerprint", "w") as f:
                    f.write(local_fp)
            except Exception:
                pass
        return True

    logger.error("Failed to upload SSL certificate to Omada Controller via OpenAPI.")
    return False


def main():
    if len(sys.argv) < 2:
        logger.error("Usage: deploy_omada.py [deploy|check] [cert_path] [key_path] [options_json_path]")
        sys.exit(1)

    first_arg = sys.argv[1]
    if first_arg in ["deploy", "check"]:
        cert_path = sys.argv[2] if len(sys.argv) > 2 else ""
        key_path = sys.argv[3] if len(sys.argv) > 3 else ""
        options_file = sys.argv[4] if len(sys.argv) > 4 else "/data/options.json"
    else:
        cert_path = sys.argv[1]
        key_path = sys.argv[2] if len(sys.argv) > 2 else ""
        options_file = sys.argv[3] if len(sys.argv) > 3 else "/data/options.json"

    success = execute_deployment(cert_path, key_path, options_file)
    if not success:
        sys.exit(1)


if __name__ == "__main__":
    main()
