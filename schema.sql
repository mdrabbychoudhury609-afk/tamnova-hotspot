CREATE TABLE IF NOT EXISTS packages (
    id SERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    price NUMERIC NOT NULL,
    duration_minutes INT NOT NULL,
    download_kbps INT DEFAULT 0,
    upload_kbps INT DEFAULT 0,
    is_active BOOLEAN DEFAULT TRUE
);

INSERT INTO packages (name, price, duration_minutes, download_kbps, upload_kbps) VALUES
('১ ঘণ্টা স্পিড প্যাক', 10, 60, 5120, 2048),
('২৪ ঘণ্টা আনলিমিটেড', 30, 1440, 10240, 5120),
('৭ দিন সুপার প্যাক', 150, 10080, 15360, 5120);

CREATE TABLE IF NOT EXISTS sessions (
    id SERIAL PRIMARY KEY,
    mac_address TEXT NOT NULL,
    ip_address TEXT,
    package_name TEXT,
    amount NUMERIC DEFAULT 0,
    status TEXT DEFAULT 'active',
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
);
