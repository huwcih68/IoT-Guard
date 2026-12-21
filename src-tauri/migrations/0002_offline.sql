INSERT INTO schema_migrations VALUES (2,unixepoch()*1000);
CREATE TABLE offline_selection(
 slot TEXT PRIMARY KEY CHECK(slot IN ('active','previous')),
 model TEXT NOT NULL, version TEXT NOT NULL, FOREIGN KEY(model,version) REFERENCES ai_models
);
CREATE TABLE offline_scores(
 session TEXT REFERENCES monitoring_sessions ON DELETE CASCADE,
 model TEXT NOT NULL, version TEXT NOT NULL, origin TEXT NOT NULL, ts INTEGER NOT NULL,
 result TEXT NOT NULL CHECK(json_valid(result)), PRIMARY KEY(session,model,version,origin,ts),
 FOREIGN KEY(model,version) REFERENCES ai_models
);
CREATE INDEX scored_minutes ON offline_scores(session,model,version,ts);
