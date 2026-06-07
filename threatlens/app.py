from flask import Flask, render_template, jsonify
import psycopg2
import os
from dotenv import load_dotenv
from pathlib import Path

load_dotenv(Path(__file__).resolve().parent / ".env")

app = Flask(__name__)

def get_db_connection():
    host = os.getenv("DB_HOST", "127.0.0.1")
    if host == "localhost":
        host = "127.0.0.1"
    return psycopg2.connect(
        host=host,
        port=os.getenv("DB_PORT", "5432"),
        dbname=os.getenv("DB_NAME"),
        user=os.getenv("DB_USER"),
        password=os.getenv("DB_PASSWORD")
    )

@app.route("/")
def dashboard():
    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("SELECT COUNT(*) FROM threat_events")
    total_threats = cur.fetchone()[0]

    cur.execute("SELECT COUNT(*) FROM threat_events WHERE severity = 'CRITICAL'")
    critical_threats = cur.fetchone()[0]

    cur.execute("SELECT COUNT(*) FROM threat_events WHERE severity = 'HIGH'")
    high_threats = cur.fetchone()[0]

    cur.execute("SELECT COUNT(*) FROM threat_events WHERE severity = 'MEDIUM'")
    medium_threats = cur.fetchone()[0]

    cur.execute("SELECT COUNT(*) FROM threat_events WHERE severity = 'LOW'")
    low_threats = cur.fetchone()[0]

    cur.execute("SELECT COALESCE(SUM(estimated_loss_usd), 0) FROM risk_scores")
    total_exposure = cur.fetchone()[0]

    cur.execute("SELECT COUNT(*) FROM alerts_log")
    total_alerts = cur.fetchone()[0]

    cur.execute("""
        SELECT country, COUNT(*) as attacks
        FROM threat_events
        GROUP BY country
        ORDER BY attacks DESC
        LIMIT 5
    """)
    top_countries = cur.fetchall()

    cur.execute("""
        SELECT ip_address, country, city, abuse_score, severity, detected_at
        FROM threat_events
        ORDER BY detected_at DESC
        LIMIT 10
    """)
    recent_threats = cur.fetchall()

    cur.close()
    conn.close()

    return render_template("dashboard.html",
        total_threats=total_threats,
        critical_threats=critical_threats,
        high_threats=high_threats,
        medium_threats=medium_threats,
        low_threats=low_threats,
        total_exposure=f"{total_exposure:,.2f}",
        total_alerts=total_alerts,
        top_countries=top_countries,
        recent_threats=recent_threats
    )

@app.route("/api/threats")
def api_threats():
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("""
        SELECT ip_address, country, city, latitude, longitude, abuse_score, severity
        FROM threat_events
        WHERE latitude != 0 AND longitude != 0
    """)
    rows = cur.fetchall()
    cur.close()
    conn.close()

    threats = []
    for row in rows:
        threats.append({
            "ip": row[0],
            "country": row[1],
            "city": row[2],
            "lat": row[3],
            "lon": row[4],
            "score": row[5],
            "severity": row[6]
        })
    return jsonify(threats)


@app.route("/threats")
def threats_page():
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("""
        SELECT ip_address, country, city, abuse_score, threat_type, severity, detected_at
        FROM threat_events
        ORDER BY abuse_score DESC
    """)
    threats = cur.fetchall()
    cur.close()
    conn.close()
    return render_template("threats.html", threats=threats)
if __name__ == "__main__":
    app.run(debug=True)