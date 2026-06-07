import psycopg2
import os
from dotenv import load_dotenv
from pathlib import Path

load_dotenv(Path(__file__).resolve().parent / ".env")


def get_db_connection():
    return psycopg2.connect(
        host=os.getenv("DB_HOST"),
        port=os.getenv("DB_PORT"),
        dbname=os.getenv("DB_NAME"),
        user=os.getenv("DB_USER"),
        password=os.getenv("DB_PASSWORD")
    )

def test_database():
    print("TEST 1 — Database Connection")
    try:
        conn = get_db_connection()
        print("  PASSED — Connected to PostgreSQL\n")
        conn.close()
    except Exception as e:
        print(f"  FAILED — {e}\n")

def test_threat_data():
    print("TEST 2 — Threat Events Table")
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM threat_events")
        count = cur.fetchone()[0]
        print(f"  PASSED — {count} threats in database\n")
        cur.close()
        conn.close()
    except Exception as e:
        print(f"  FAILED — {e}\n")

def test_assets():
    print("TEST 3 — Business Assets Table")
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM business_assets")
        count = cur.fetchone()[0]
        print(f"  PASSED — {count} assets in database\n")
        cur.close()
        conn.close()
    except Exception as e:
        print(f"  FAILED — {e}\n")

def test_risk_scores():
    print("TEST 4 — Risk Scores Table")
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*), SUM(estimated_loss_usd) FROM risk_scores")
        count, total = cur.fetchone()
        print(f"  PASSED — {count} risk records")
        print(f"  Total exposure: ${total:,.2f}\n")
        cur.close()
        conn.close()
    except Exception as e:
        print(f"  FAILED — {e}\n")

def test_top_threats():
    print("TEST 5 — Top 3 Critical Threats")
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("""
            SELECT ip_address, country, abuse_score 
            FROM threat_events 
            ORDER BY abuse_score DESC 
            LIMIT 3
        """)
        rows = cur.fetchall()
        for ip, country, score in rows:
            print(f"  {ip} | {country} | Score: {score}")
        print("  PASSED\n")
        cur.close()
        conn.close()
    except Exception as e:
        print(f"  FAILED — {e}\n")

def test_biggest_risk():
    print("TEST 6 — Biggest Business Risk")
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("""
            SELECT t.country, b.asset_name, r.estimated_loss_usd
            FROM risk_scores r
            JOIN threat_events t ON r.threat_id = t.id
            JOIN business_assets b ON r.asset_id = b.id
            ORDER BY r.estimated_loss_usd DESC
            LIMIT 1
        """)
        country, asset, loss = cur.fetchone()
        print(f"  Highest risk: {country} attacking {asset}")
        print(f"  Estimated loss: ${loss:,.2f}")
        print("  PASSED\n")
        cur.close()
        conn.close()
    except Exception as e:
        print(f"  FAILED — {e}\n")

print("=" * 50)
print("   THREATLENS — DAY 1 PIPELINE TEST")
print("=" * 50)
print()

test_database()
test_threat_data()
test_assets()
test_risk_scores()
test_top_threats()
test_biggest_risk()

print("=" * 50)
print("   ALL TESTS COMPLETE — DAY 1 DONE!")
print("=" * 50)