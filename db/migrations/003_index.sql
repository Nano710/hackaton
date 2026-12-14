-- Aucun endpoint ne filtre par action ou type. Garder les index
-- de recherche forensique, de retention et de crypto-effacement.
DROP INDEX IF EXISTS events_action;
DROP INDEX IF EXISTS events_event_type;
CREATE INDEX IF NOT EXISTS audit_client_rate ON audit_log ((details->>'client'),at DESC)
    WHERE action IN ('forensic_search','decrypt');
