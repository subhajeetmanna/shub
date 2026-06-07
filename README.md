# 🛡 ThreatLens — Business Threat Intelligence Platform

A real-time cybersecurity dashboard that pulls live malicious IP data,

maps attacks worldwide, and calculates business financial risk in dollars.

Built with Python, PostgreSQL, and Flask.

## Features

- Live threat feed from AbuseIPDB

- World map showing attack origins

- Dollar-value business risk scoring

- Email alerts for critical threats

- Searchable threats table

- Severity breakdown charts

## Tech Stack

- Python 3.11

- PostgreSQL

- Flask

- Leaflet.js (maps)

- Chart.js (charts)

- AbuseIPDB API

- IPGeolocation API

## Setup

### 1. Clone the repo

git clone [https://github.com/yourusername/threatlens.git](https://github.com/yourusername/threatlens.git)

cd threatlens

### 2. Install dependencies

pip install flask pandas requests psycopg2-binary sqlalchemy plotly scikit-learn python-dotenv flask-sqlalchemy

### 3. Create .env file

DB_HOST=[localhost](http://localhost)

DB_PORT=5432

DB_NAME=threatlens

DB_USER=postgres

DB_PASSWORD=yourpassword

ABUSEIPDB_KEY=your_key

IPGEO_KEY=your_key

EMAIL_SENDER=your_gmail

EMAIL_PASSWORD=your_app_password

EMAIL_RECEIVER=your_gmail

### 4. Run the fetcher

python [fetcher.py](http://fetcher.py)

### 5. Run the scorer

python [scorer.py](http://scorer.py)

### 6. Start the dashboard

python [app.py](http://app.py)

Open [http://127.0.0.1:5000](http://127.0.0.1:5000)

## Screenshots

(Add screenshots of your dashboard here)

## License

MIT