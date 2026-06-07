import os
from pathlib import Path

import psycopg2
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent / ".env")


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

def calculate_risk_score(abuse_score, asset_value):
    threat_factor = abuse_score / 100
    asset_factor = asset_value / 200000
    risk = round(threat_factor * asset_factor * 100, 2)
    return min(risk, 100)

def calculate_estimated_loss(abuse_score, asset_value):
    probability = abuse_score / 100
    exposure = asset_value * 0.3
    return round(probability * exposure, 2)

def run_scorer():
    print("\n--- ThreatLens Risk Scorer Started ---\n")
    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("SELECT id, abuse_score, severity FROM threat_events")
    threats = cur.fetchall()

    cur.execute("SELECT id, asset_name, value_usd FROM business_assets")
    assets = cur.fetchall()

    cur.execute("DELETE FROM risk_scores")
    conn.commit()

    total = 0
    for threat in threats:
        threat_id, abuse_score, severity = threat
        for asset in assets:
            asset_id, asset_name, value_usd = asset

            risk_score = calculate_risk_score(abuse_score, value_usd)
            estimated_loss = calculate_estimated_loss(abuse_score, value_usd)

            cur.execute("""
                INSERT INTO risk_scores (threat_id, asset_id, risk_score, estimated_loss_usd)
                VALUES (%s, %s, %s, %s)
            """, (threat_id, asset_id, risk_score, estimated_loss))
            total += 1

    conn.commit()

    print(f"Scored {len(threats)} threats against {len(assets)} assets")
    print(f"Total risk records created: {total}\n")

    cur.execute("""
        SELECT 
            t.ip_address,
            t.country,
            b.asset_name,
            r.risk_score,
            r.estimated_loss_usd
        FROM risk_scores r
        JOIN threat_events t ON r.threat_id = t.id
        JOIN business_assets b ON r.asset_id = b.id
        ORDER BY r.estimated_loss_usd DESC
        LIMIT 5
    """)

    rows = cur.fetchall()
    print("Top 5 Highest Risk Combinations:")
    print("-" * 60)
    for row in rows:
        ip, country, asset, score, loss = row
        print(f"IP: {ip} ({country})")
        print(f"Asset: {asset} | Risk Score: {score} | Est. Loss: ${loss:,.2f}")
        print()

    cur.execute("SELECT SUM(estimated_loss_usd) FROM risk_scores")
    total_exposure = cur.fetchone()[0]
    print(f"TOTAL BUSINESS EXPOSURE: ${total_exposure:,.2f}")
    print("\n--- Scoring Complete ---")

    cur.close()
    conn.close()


if __name__ == "__main__":
    run_scorer()