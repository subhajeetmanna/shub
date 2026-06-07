CREATE TABLE threat_events (
    id SERIAL PRIMARY KEY,
    ip_address VARCHAR(50),
    country VARCHAR(100),
    city VARCHAR(100),
    latitude FLOAT,
    longitude FLOAT,
    abuse_score INTEGER,
    threat_type VARCHAR(100),
    severity VARCHAR(20),
    detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE business_assets (
    id SERIAL PRIMARY KEY,
    asset_name VARCHAR(100),
    asset_type VARCHAR(50),
    value_usd INTEGER,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE risk_scores (
    id SERIAL PRIMARY KEY,
    threat_id INTEGER REFERENCES threat_events(id),
    asset_id INTEGER REFERENCES business_assets(id),
    risk_score FLOAT,
    estimated_loss_usd FLOAT,
    scored_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE alerts_log (
    id SERIAL PRIMARY KEY,
    threat_id INTEGER REFERENCES threat_events(id),
    alert_type VARCHAR(50),
    message TEXT,
    sent_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO business_assets (asset_name, asset_type, value_usd) VALUES
('Main Web Server', 'server', 50000),
('Customer Database', 'database', 120000),
('Payment System', 'payment', 200000),
('Employee Portal', 'portal', 30000),
('Email Server', 'server', 25000);



SELECT * FROM business_assets;

