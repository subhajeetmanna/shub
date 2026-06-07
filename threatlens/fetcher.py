import os
from pathlib import Path

import psycopg2
import requests
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent / ".env")

ABUSE_KEY = os.getenv("ABUSEIPDB_KEY")
IPGEO_KEY = os.getenv("IPGEO_KEY")


def get_db_connection():
    host = os.getenv("DB_HOST", "127.0.0.1")
    if host == "localhost":
        host = "127.0.0.1"
    return psycopg2.connect(
        host=host,
        port=os.getenv("DB_PORT", "5432"),
        dbname=os.getenv("DB_NAME"),
        user=os.getenv("DB_USER"),
        password=os.getenv("DB_PASSWORD"),
    )


def verify_setup():
    missing = [
        name
        for name, value in [
            ("ABUSEIPDB_KEY", ABUSE_KEY),
            ("IPGEO_KEY", IPGEO_KEY),
            ("DB_NAME", os.getenv("DB_NAME")),
            ("DB_USER", os.getenv("DB_USER")),
            ("DB_PASSWORD", os.getenv("DB_PASSWORD")),
        ]
        if not value
    ]
    if missing:
        raise RuntimeError(
            f"Missing env vars in threatlens/.env: {', '.join(missing)}"
        )

    try:
        conn = get_db_connection()
        conn.close()
    except psycopg2.Error as e:
        raise RuntimeError(
            "Cannot connect to PostgreSQL. Update DB_PASSWORD in "
            "threatlens/.env to match your local postgres user password."
        ) from e


def get_threat_ips():
    print("Fetching threat IPs from AbuseIPDB...")
    url = "https://api.abuseipdb.com/api/v2/blacklist"
    headers = {"Key": ABUSE_KEY, "Accept": "application/json"}
    params = {"confidenceMinimum": 90, "limit": 20}

    response = requests.get(url, headers=headers, params=params, timeout=30)
    response.raise_for_status()
    data = response.json()
    ips = [entry["ipAddress"] for entry in data["data"]]
    print(f"Got {len(ips)} malicious IPs")
    return ips


def get_ip_details(ip):
    url = "https://api.ipgeolocation.io/ipgeo"
    params = {"apiKey": IPGEO_KEY, "ip": ip}
    response = requests.get(url, params=params, timeout=30)
    response.raise_for_status()
    return response.json()


def get_abuse_score(ip):
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": ABUSE_KEY, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": 90}
    response = requests.get(url, headers=headers, params=params, timeout=30)
    response.raise_for_status()
    data = response.json()
    return data["data"]["abuseConfidenceScore"]


def get_severity(score):
    if score >= 90:
        return "CRITICAL"
    if score >= 70:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


def save_threat(cur, ip, country, city, lat, lon, abuse_score, severity):
    cur.execute(
        """
        INSERT INTO threat_events
        (ip_address, country, city, latitude, longitude, abuse_score, threat_type, severity)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (ip_address) DO UPDATE SET
            country = EXCLUDED.country,
            city = EXCLUDED.city,
            latitude = EXCLUDED.latitude,
            longitude = EXCLUDED.longitude,
            abuse_score = EXCLUDED.abuse_score,
            severity = EXCLUDED.severity,
            detected_at = CURRENT_TIMESTAMP
        """,
        (ip, country, city, lat, lon, abuse_score, "MALICIOUS_IP", severity),
    )


def run_fetcher():
    print("\n--- ThreatLens Fetcher Started ---\n")
    verify_setup()

    ips = get_threat_ips()
    saved = 0
    skipped = 0

    conn = get_db_connection()
    cur = conn.cursor()

    try:
        for i, ip in enumerate(ips):
            try:
                print(f"Processing {i + 1}/{len(ips)}: {ip}")
                geo = get_ip_details(ip)
                score = get_abuse_score(ip)
                severity = get_severity(score)

                country = geo.get("country_name", "Unknown")
                city = geo.get("city", "Unknown")
                lat = float(geo.get("latitude", 0))
                lon = float(geo.get("longitude", 0))

                save_threat(cur, ip, country, city, lat, lon, score, severity)
                conn.commit()
                saved += 1
                print(f"  Saved — {country} | Score: {score} | {severity}")

            except Exception as e:
                conn.rollback()
                skipped += 1
                print(f"  Skipped {ip} — {e}")
    finally:
        cur.close()
        conn.close()

    print(
        f"\n--- Done! Saved {saved}/{len(ips)} threats"
        + (f" ({skipped} skipped)" if skipped else "")
        + " ---\n"
    )


if __name__ == "__main__":
    run_fetcher()
