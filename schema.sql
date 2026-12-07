CREATE TABLE IF NOT EXISTS app_policy (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    policy_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

INSERT OR IGNORE INTO app_policy (id, policy_json, updated_at)
VALUES (
    1,
    '{"enabled":true,"maintenance":false,"blocked":false,"minVersionCode":0,"latestVersionName":"2.4.5","updateUrl":"","message":"KianNet is running"}',
    unixepoch()
);
