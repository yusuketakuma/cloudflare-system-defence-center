-- R8 direct access: bounded SSH and separately accepted screen-sharing sessions.
CREATE TABLE support_direct_sessions (
  tenant_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  case_id TEXT NOT NULL,
  device_id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('ssh','screen')),
  connection_method TEXT NOT NULL CHECK(connection_method IN ('cloudflared_tunnel','access_infrastructure_ssh','vnc_tunnel')),
  operator_ref TEXT NOT NULL,
  ticket_id TEXT NOT NULL,
  purpose TEXT NOT NULL,
  customer_consent_id TEXT NOT NULL,
  mfa_receipt_id TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('requested','active','ending','ended','expired','canceled')),
  starts_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  extension_count INTEGER NOT NULL DEFAULT 0 CHECK(extension_count >= 0),
  non_admin_account INTEGER NOT NULL CHECK(non_admin_account IN (0,1)),
  patient_data_read INTEGER NOT NULL CHECK(patient_data_read IN (0,1)),
  lan_routing INTEGER NOT NULL CHECK(lan_routing IN (0,1)),
  allow_root INTEGER NOT NULL CHECK(allow_root IN (0,1)),
  port_forwarding TEXT NOT NULL CHECK(port_forwarding IN ('disabled','bounded')),
  agent_forwarding INTEGER NOT NULL CHECK(agent_forwarding IN (0,1)),
  file_transfer INTEGER NOT NULL CHECK(file_transfer IN (0,1)),
  recording_enabled INTEGER NOT NULL CHECK(recording_enabled IN (0,1)),
  clipboard_enabled INTEGER NOT NULL CHECK(clipboard_enabled IN (0,1)),
  screen_view_scope TEXT,
  screen_retention TEXT,
  end_proof TEXT,
  ended_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  CHECK(expires_at>starts_at),
  PRIMARY KEY(tenant_id,session_id),
  FOREIGN KEY(tenant_id,case_id) REFERENCES support_cases(tenant_id,case_id)
);
CREATE INDEX support_direct_watchdog ON support_direct_sessions(state,expires_at);

CREATE TABLE support_direct_extensions (
  tenant_id TEXT NOT NULL,
  extension_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  approval_id TEXT NOT NULL,
  mfa_receipt_id TEXT NOT NULL,
  previous_expires_at INTEGER NOT NULL,
  new_expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY(tenant_id,extension_id),
  UNIQUE(tenant_id,session_id,approval_id),
  FOREIGN KEY(tenant_id,session_id) REFERENCES support_direct_sessions(tenant_id,session_id)
);

CREATE TABLE support_direct_events (
  tenant_id TEXT NOT NULL,
  event_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  action TEXT NOT NULL,
  result TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY(tenant_id,event_id),
  FOREIGN KEY(tenant_id,session_id) REFERENCES support_direct_sessions(tenant_id,session_id)
);
