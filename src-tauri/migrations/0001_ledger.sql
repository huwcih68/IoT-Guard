CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, applied_ms INTEGER NOT NULL);
INSERT INTO schema_migrations VALUES(1, unixepoch()*1000);
CREATE TABLE network_interfaces(id TEXT PRIMARY KEY, last_seen INTEGER NOT NULL, description TEXT);
CREATE TABLE sensors(id TEXT PRIMARY KEY, name TEXT NOT NULL, last_seen INTEGER, state TEXT);
CREATE TABLE monitoring_sessions(
 id TEXT PRIMARY KEY, name TEXT NOT NULL, source TEXT NOT NULL CHECK(source IN ('Imported','Live','Remote')),
 start INTEGER NOT NULL, end INTEGER NOT NULL CHECK(end>=start), size INTEGER NOT NULL,
 devices INTEGER DEFAULT 0, packets INTEGER DEFAULT 0, bytes INTEGER DEFAULT 0, alerts INTEGER DEFAULT 0,
 windows_omitted INTEGER DEFAULT 0, alerts_omitted INTEGER DEFAULT 0,
 interface TEXT REFERENCES network_interfaces(id) ON DELETE SET NULL, sensor TEXT REFERENCES sensors(id) ON DELETE SET NULL,
 created INTEGER NOT NULL DEFAULT (unixepoch('subsec')*1000));
CREATE INDEX recent_sessions ON monitoring_sessions(created DESC);
CREATE TABLE capture_files(session TEXT REFERENCES monitoring_sessions ON DELETE CASCADE, name TEXT, size INTEGER NOT NULL, PRIMARY KEY(session,name));
CREATE TABLE network_flows(session TEXT REFERENCES monitoring_sessions ON DELETE CASCADE, seq INTEGER, event TEXT NOT NULL CHECK(json_valid(event)),
 ts INTEGER GENERATED ALWAYS AS (event->>'ts'), src TEXT GENERATED ALWAYS AS (event->>'src'), dst TEXT GENERATED ALWAYS AS (event->>'dst'),
 PRIMARY KEY(session,seq));
CREATE INDEX flow_time ON network_flows(session,ts);
CREATE INDEX flow_owner ON network_flows(session,src,dst);
CREATE TABLE dns_queries(session TEXT, seq INTEGER, domain TEXT NOT NULL, PRIMARY KEY(session,seq),
 FOREIGN KEY(session,seq) REFERENCES network_flows ON DELETE CASCADE);
CREATE INDEX dns_name ON dns_queries(session,domain);
CREATE TABLE devices(session TEXT REFERENCES monitoring_sessions ON DELETE CASCADE, id TEXT, data TEXT NOT NULL, PRIMARY KEY(session,id));
CREATE TABLE device_addresses(session TEXT, device TEXT, ip TEXT, PRIMARY KEY(session,device,ip),
 FOREIGN KEY(session,device) REFERENCES devices ON DELETE CASCADE);
CREATE TABLE device_classifications(session TEXT, device TEXT, label TEXT, confidence REAL CHECK(confidence BETWEEN 0 AND 1),
 PRIMARY KEY(session,device), FOREIGN KEY(session,device) REFERENCES devices ON DELETE CASCADE);
CREATE TABLE device_profiles(session TEXT REFERENCES monitoring_sessions ON DELETE CASCADE, device TEXT, name TEXT NOT NULL, trusted INTEGER NOT NULL DEFAULT 0, tags TEXT NOT NULL DEFAULT '[]',PRIMARY KEY(session,device));
CREATE TABLE behavior_baselines(session TEXT, device TEXT, profile TEXT NOT NULL, PRIMARY KEY(session,device), FOREIGN KEY(session,device) REFERENCES devices ON DELETE CASCADE);
CREATE TABLE feature_windows(session TEXT, device TEXT, start INTEGER, seconds INTEGER, data TEXT NOT NULL,
 PRIMARY KEY(session,device,seconds,start), FOREIGN KEY(session,device) REFERENCES devices ON DELETE CASCADE);
CREATE INDEX window_time ON feature_windows(session,seconds,start);
CREATE VIEW device_statistics AS SELECT session,id,data->>'sent' AS sent,data->>'received' AS received,data->>'risk' AS risk FROM devices;
CREATE VIEW traffic_statistics AS SELECT id AS session,start,end,packets,bytes FROM monitoring_sessions;
CREATE TABLE detection_rules(id TEXT PRIMARY KEY,definition TEXT NOT NULL);
CREATE TABLE alerts(session TEXT, id TEXT, device TEXT NOT NULL, rule TEXT REFERENCES detection_rules, data TEXT NOT NULL, PRIMARY KEY(session,id), FOREIGN KEY(session,device) REFERENCES devices ON DELETE CASCADE);
CREATE INDEX alerts_by_device ON alerts(session,device,rule);
CREATE TABLE alert_evidence(session TEXT,alert TEXT,seq INTEGER,description TEXT,PRIMARY KEY(session,alert),FOREIGN KEY(session,alert) REFERENCES alerts ON DELETE CASCADE, FOREIGN KEY(session,seq) REFERENCES network_flows ON DELETE CASCADE);
CREATE INDEX evidence_by_event ON alert_evidence(session,seq);
CREATE TABLE alert_notes(session TEXT REFERENCES monitoring_sessions ON DELETE CASCADE,alert TEXT, status TEXT NOT NULL,note TEXT NOT NULL,PRIMARY KEY(session,alert));
CREATE TABLE risk_history(session TEXT,device TEXT,ts INTEGER,details TEXT NOT NULL,PRIMARY KEY(session,device,ts),FOREIGN KEY(session,device) REFERENCES devices ON DELETE CASCADE);
CREATE TABLE threat_indicators(value TEXT PRIMARY KEY, source TEXT NOT NULL,confidence REAL CHECK(confidence BETWEEN 0 AND 1),expires INTEGER,updated INTEGER);
CREATE TABLE datasets(id TEXT PRIMARY KEY, manifest TEXT NOT NULL);
CREATE TABLE ai_models(id TEXT, version TEXT, metadata TEXT NOT NULL, PRIMARY KEY(id,version));
CREATE TABLE ai_training_runs(id INTEGER PRIMARY KEY, job TEXT NOT NULL, started INTEGER, finished INTEGER, status TEXT);
CREATE TABLE ai_predictions(session TEXT,device TEXT,model TEXT,version TEXT,ts INTEGER,score REAL,FOREIGN KEY(session,device) REFERENCES devices ON DELETE CASCADE, FOREIGN KEY(model,version) REFERENCES ai_models);
CREATE TABLE reports(id INTEGER PRIMARY KEY,session TEXT REFERENCES monitoring_sessions ON DELETE CASCADE,format TEXT NOT NULL, size INTEGER, created INTEGER);
CREATE TABLE app_settings(id INTEGER PRIMARY KEY CHECK(id=1), data TEXT NOT NULL CHECK(json_valid(data)));
INSERT INTO app_settings VALUES (1,'{}');
CREATE TABLE audit_logs(id INTEGER PRIMARY KEY, action TEXT NOT NULL, ts INTEGER NOT NULL DEFAULT (unixepoch('subsec')*1000));
